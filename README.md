# Kaiken

[![CI](https://github.com/GotiqLab/kaiken/actions/workflows/ci.yml/badge.svg)](https://github.com/GotiqLab/kaiken/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

**The open security harness for any AI agent.** One shared case, from scope to a verified fix.

**Status:** Alpha. The latest release is v0.7.0, and `main` holds 0.8.0, which is not released yet ([changes](CHANGELOG.md)). Usable for authorized testing with a human operator. Remaining production-readiness work is tracked in [GitHub issue #8](https://github.com/GotiqLab/kaiken/issues/8).

Kaiken puts the working method of a careful security engineer into stages, gates and tools. It runs inside Claude Code, OpenCode, Codex, Cursor, Gemini CLI, GitHub Copilot, Windsurf and any SKILL.md or MCP-capable agent. It also has its own agent loop and an autonomous `kaiken scan` command with a Docker sandbox, an optional scope-checked browser, skill packs and read-only subagents.

- Start with permission, scope and a budget.
- Map the system. Pick one to three leads worth testing.
- Prove a lead with evidence. No proof, no report.
- Write a report a busy engineer can act on.
- Verify the fix against the security property, not only the old proof of concept.
- Keep everything in one case folder that survives a switch between assistants.

Beginners get coaching at each stage. Experienced testers get the same standard in a shorter form.

## Quick start

From this repo (Python 3.11 or newer, [uv](https://docs.astral.sh/uv/)):

```bash
# terminal 1: start the bundled practice range
uv run python -m kaiken.range --port 8765

# terminal 2: install the MCP extra, set a model provider key, and run a complete scan
uv sync --extra mcp                   # adds the MCP server dependency
export ANTHROPIC_API_KEY=...          # or OPENAI_API_KEY, or set KAIKEN_MODEL
uv run --extra mcp kaiken setup        # create a case and connect your coding agent
uv run --extra mcp kaiken doctor       # optional: check environment, provider, MCP extra and Docker
uv run --extra mcp kaiken scan --target http://127.0.0.1:8765 --authorized-by "Your Name" \
  --model YOUR-MODEL --no-sandbox
```

Replace `YOUR-MODEL` with a model id your provider offers, or set `KAIKEN_MODEL`. On PowerShell set the key with `$env:ANTHROPIC_API_KEY = "..."`. `--no-sandbox` is the way to scan without Docker; it skips Docker and the terminal/Python tools while keeping the HTTP, surface, browser and report tools. Drop it when you have built the sandbox image with `kaiken sandbox build`. The scan above hits the bundled practice range; it describes its own endpoints at `/openapi.json`, so the agent finds the surface and a real bug instead of guessing paths. `--model` (or `KAIKEN_MODEL`) and the provider key are checked before Docker is touched, and the target must answer before the scan starts.

CLI exit codes: `0` success (for a scan, a completed scan with no proven finding at or above `--fail-on`), `1` error, `2` a scan proved a finding at or above `--fail-on`, `3` unfinished scan, and `64` a usage or argument error such as an unknown option or bad value. Earlier builds returned `2` for both a finding and a usage error; scripts that check for bad arguments should check `64`.

`setup` is idempotent: it creates a case if there is none and writes the Kaiken skill and MCP config for every coding agent it detects, without overwriting your config. When it finds no host folder, it lists the supported hosts and the command form to run. Run it with `uv run --extra mcp` so the generated MCP config starts the same Python that has the `mcp` package. `setup`, `install` and `doctor` warn when the optional `mcp` package is missing. `init`, `setup` and `install` require an existing project folder; a mistyped `--path` is refused without creating a folder or case, and `install` checks host configs before it creates a case. `set` and the other case edit commands also refuse to run without a case and leave no `.kaiken/` artifact behind. In a git project, `setup`, `install`, `init` and `new` warn when `.kaiken/` is not ignored and offer to add it to `.gitignore`. A differing `SKILL.md` is left in place with a warning; `kaiken install HOST --force` replaces it. `doctor` is read-only and offline; it reports the interpreter, the case, whether `.kaiken/` is git-ignored, and whether the provider key, Docker, the sandbox image, Playwright and the `mcp` package are present. `doctor --path` on a folder that does not exist fails and names the missing folder. It checks Docker when the selected context points at a local socket (including Docker Desktop's `desktop-linux` and `desktop-windows`) and skips remote or unknown contexts.

To run the steps by hand instead:

```bash
uv sync --extra all                   # mcp and browser extras; both optional
uv run kaiken init --track engineer --mode guided
uv run kaiken next
```

`kaiken next` prints one example command for each missing item, and `kaiken set --help` lists the editable fields and when to use JSON or plain text.

Connect it to the assistant you use:

```bash
uv run kaiken install all              # every supported host
uv run kaiken install claude cursor    # or pick hosts
uv run kaiken install codex
```

`install` writes the Kaiken skill and the project-scoped MCP server config where the host has a known config file. It keeps your existing config entries and refuses to rewrite invalid JSON or TOML. If the project has no case yet, it creates a default engineer/guided case; use `kaiken new --track bounty` for a bounty target. Restart the assistant and approve the `kaiken` MCP server the first time.

For daily use, install the `kaiken` command:

```bash
uv tool install ".[mcp]"              # add [all] for the browser too
kaiken init --track engineer --mode guided
kaiken install all
```

To install the current `main` without a checkout:

```bash
uv tool install "kaiken[mcp] @ git+https://github.com/GotiqLab/kaiken"
```

Kaiken is not on PyPI yet, so install it from a checkout or from a [release](https://github.com/GotiqLab/kaiken/releases). [docs/RELEASING.md](docs/RELEASING.md) shows how to verify a downloaded release.

The generated MCP config runs `python -I -m kaiken` with the interpreter that ran `install`, so it always starts the same install. `-I` isolates Python: it keeps a hostile project folder off `sys.path` and ignores environment overrides such as `PYTHONPATH`, so the repo cannot shadow `kaiken` or the standard library. Installing writes a fresh server entry without keeping unknown keys from an existing project config. To use a specific command instead, set `KAIKEN_BIN` to its full path before running `install`.

Check the sandbox before a scan:

```bash
kaiken sandbox status
kaiken sandbox build                   # builds the bundled Kali image; not needed with --no-sandbox
```

## The stages

| Stage | What it asks for | Gate |
|---|---|---|
| 1. Scope | Permission, in-scope targets, out-of-scope, budget, rules | All written before testing |
| 2. Map | Read API docs, crawl and scripts first; assets, entry points, trust boundaries, short flow | At least one of each; warns when no request is recorded; fills assets and entry points from the recorded surface |
| 3. Pick | One to three hypotheses from the recorded surface, with impact and test plan | Complete fields, approval for active tests; warns when no request is recorded |
| 4. Prove | Baseline, minimal probe, evidence, proof sentence | A proven hypothesis with linked evidence |
| 5. Report | Title, severity, steps, impact, fix, verification | Redacted evidence, proven hypothesis, private; warns when most budget is left, listing refused or skipped items with one next idea each |
| 6. Fix | Proposal, owner, approval if applied | Required for the engineer track, optional for bounty |
| 7. Retest | Security property, revision, PoC result, property result, or not run with a reason | Outcome matches both results; not_run takes a reason and no boolean answers |
| 8. Retro | One learning and one reusable pattern | Note written, then close |

A fix that only blocks the original payload is not proof of a fix. `not_reproduced` counts only when the old proof of concept fails (`poc_passed: false`) and the security property passes (`property_passed: true`). Reports say "fixed" only when Kaiken ran the retest itself; a typed answer is shown as the tester's statement. Kaiken warns when the old proof still works while the property check claims success. With no fix to retest, record `outcome: not_run` with a `reason` and no `poc_passed` or `property_passed` answers; the report shows it as not run. After the report stage, Kaiken tells the agent it can close honestly when there is no fix to retest.

## Two tracks, two modes

- **Engineer track:** test your own software and end with a verified fix.
- **Bounty track:** test a bug bounty target or a lab. Fix and retest are optional and can be skipped with a reason.
- **Guided mode:** shows why each step matters, the habit of a top engineer and common mistakes.
- **Pro mode:** shows only the checklist and the gate. Same standard, less reading.

## Use it from any agent

| Host | Skill file | MCP config |
|---|---|---|
| Claude Code | `.claude/skills/kaiken/SKILL.md` | `.mcp.json` (`mcpServers.kaiken`, `type: "stdio"`) |
| OpenCode | `.opencode/skills/kaiken/SKILL.md` | `opencode.json` (`mcp.servers.kaiken`) |
| Codex | `.agents/skills/kaiken/SKILL.md` | `.codex/config.toml` (`[mcp_servers.kaiken]`) |
| Cursor | `.agents/skills/kaiken/SKILL.md` | `.cursor/mcp.json` (`mcpServers.kaiken`) |
| Gemini CLI | `.agents/skills/kaiken/SKILL.md` | `.gemini/settings.json` (`mcpServers.kaiken`) |
| GitHub Copilot | `.agents/skills/kaiken/SKILL.md` | `.mcp.json` (`mcpServers.kaiken`, `type: "stdio"`) |
| Windsurf | `.agents/skills/kaiken/SKILL.md` | skill only; add the server in IDE settings |
| Any SKILL.md agent | `.agents/skills/kaiken/SKILL.md` | point your MCP client at `kaiken mcp <project>` |

Claude Code and GitHub Copilot share `.mcp.json`. The installer writes one `kaiken` entry there with `type: "stdio"`, which both hosts accept, and a connected entry counts for both hosts.

Most agents read project skills from `.agents/skills`, so the installer writes the same skill there for those hosts. Any skills CLI agent can also install the skill directly from this repo:

```bash
npx skills add GotiqLab/kaiken
```

The MCP server exposes 54 tools, including case management, `kaiken_record_finding` (lead, evidence, proof and report fields in one call), `kaiken_verify` (a second check of high and critical findings by a fresh subagent, no extra model key needed), `kaiken_check`, `kaiken_advance`, `kaiken_report`, the API surface tools (`kaiken_js_routes`, `kaiken_surface`, `kaiken_source_routes`, `kaiken_surface_import`, `kaiken_surface_sweep`, `kaiken_surface_test`, `kaiken_surface_skip`, `kaiken_coverage`), the crawl and passive check tools (`kaiken_crawl`, `kaiken_traffic_checks`), the code-decided checker, canary and AI test tools (`kaiken_checker`, `kaiken_canary`, `kaiken_ai_check`), the proof and retest tools (`kaiken_proof_script`, `kaiken_retest`), the created-object and scope-request tools (`kaiken_record_created`, `kaiken_body_fields`, `kaiken_request_scope`), HAR import (`kaiken_import_har`) and scope-checked HTTP tools (`kaiken_http_request`, `kaiken_http_replay`, `kaiken_http_body`, `kaiken_http_history`, `kaiken_http_diff`, `kaiken_http_batch`, `kaiken_websocket`, `kaiken_http_cookies`, `kaiken_http_login`, `kaiken_access_matrix`). Related actions are grouped to keep the list small: `kaiken_browser` takes one `action` (`goto`, `snapshot`, `click`, `fill`, `press`, `wait`, `evaluate`, `screenshot`, `back`, `forward`, `reload`, `scroll`) and optional `dialog` (`dismiss` or `accept`); `kaiken_oob` takes `start`, `new_url`, `poll` or `stop` for the local callback listener, with optional `reply_status`, `reply_content_type`, `reply_body` and `reply_location` for custom replies or redirects; `kaiken_sandbox` runs a shell command in the read-only Docker sandbox (`command`, `session`, `timeout`, `workdir`); `kaiken_skill` returns the "Which tool, when" guide with all 56 packs, or one pack by name. Host agents should send target HTTP through `kaiken_http_request` so the recorded scope, deny rules, request budget, approvals, traffic log and API surface ledger all apply; `kaiken_http_request` and `kaiken_http_replay` accept `body_base64` and `cookie_jar`, and replay reuses the recorded identity and cookie jar unless overridden. Use `kaiken_http_body` to page or search a stored response, `kaiken_http_batch` for 1 to 8 concurrent requests (needs an `active-tests` or `write-tests` grant), `kaiken_websocket` for WebSocket sessions, and `kaiken_http_cookies` to list or clear named jars. Use `kaiken_surface_sweep` to probe all untested read-only endpoints in one compact logged batch. Each request picks an identity: `operator` (configured default headers), `none` (anonymous), `custom` (agent headers only) or a named user from `scope.identities` with a saved session (`kaiken_http_login`, `kaiken_access_matrix`). If an agent must use its own HTTP tool, it can pass fetched docs (OpenAPI, GraphQL schema or introspection, `robots.txt` or sitemap) to `kaiken_surface_import` and record its request with `kaiken_surface_test`. `kaiken_crawl` fetches same-origin pages under the HTTP rules, reports forms bounded with writes marked `found, needs approval`, and records read-only candidates in the surface ledger. `kaiken_traffic_checks` runs passive checks over recorded answers and labels every result `Lead, not proof`. The CLI has the same read-only view with `kaiken case` and `kaiken surface`. Gates and approval checks run in the server, not only in the skill prompt. When a gate blocks, the tool returns `is_error` with the exact missing items.

`kaiken_browser` enforces the same scope, `http-write` approval, closed-case and time-budget checks as the own loop; it needs the `[browser]` extra and `playwright install chromium`. It reports dialogs, console messages, page errors and observed page-load requests masked as untrusted data, and treats same-origin read-only API-like requests as untested surface candidates. `kaiken_oob` stays on loopback unless a person starts `kaiken mcp` with `--oob-network` and supplies `public_url`; callback replies stay `200 text/plain ok` unless custom reply fields are set. `kaiken_sandbox` needs Docker, never runs commands on the host, mounts the project read-only, passes no host environment, removes the container at shutdown or case switch, and has no network until a person records `shell-network` approval; then recorded scope and budget apply. `kaiken_browser`, `kaiken_sandbox` and open WebSocket sessions close and reset when the pinned case changes, and the server cleanup closes them and stops the callback listener. `kaiken_checker` and `kaiken_ai_check` follow the same HTTP safety path and approval rules, `kaiken_canary` stores only hashes and its `add` action returns only the owner command, and callback or AI probes use the server's `kaiken_oob` listener. `kaiken mcp` takes `--tls-cert PATH` to trust one PEM or DER certificate for HTTPS tools and pin its SPKI hash in Chromium, plus `--header-env HEADER=ENV_VAR`, `--proxy URL` and `--min-interval-ms N` to apply the same operator headers, proxy and request pacing as `run` and `scan`. Plain `kaiken mcp <project>` needs no extra flag.

Evidence added with `kaiken_add_evidence` either cites a recorded request (`request_id`, `role`: `normal`, `attack`, `control` or `repeat`, and optional `account` naming the test account that sent it) and is marked recorded with a redacted request/response snapshot, or is typed text labelled `agent statement, not verified by Kaiken` in every export. Unknown request IDs, roles or accounts without a request ID are refused. High and critical findings need a recorded attack and a distinct recorded control request; both must have answers, fit the finding target, differ as requests and have different answers, or the proof gate refuses them. Changed-data findings also need recorded named-account reads of the affected record before and after the write, showing the change with no other write in between; without that clean proof the finding stays `unconfirmed` and cannot be high or critical. A doubtful proven finding can be moved back with `kaiken resolve H-1 --status unconfirmed`. A final report requires every gate through the report stage, not only the report fields.

The case lives in `.kaiken/`. Add `.kaiken/` to `.gitignore` inside customer projects: findings are private. Treat a `.kaiken/` folder cloned from an untrusted repo as untrusted input: inspect its scope, rules and approvals before running anything.

Host agents can list the 56 built-in security packs with `kaiken skills list` and read one with `kaiken skills show NAME`. Over MCP, `kaiken_skill` with no name returns the "Which tool, when" guide and the pack index in one call, and `kaiken_skill(name)` loads one pack. The own loop loads them with the `load_skill` tool.

## Autonomous scan

Run a scope-gated scan against targets you own or have written permission to test:

```bash
kaiken scan --target https://staging.example.test --authorized-by "Your Name"
kaiken scan --target-list scope.txt --authorized-by "Your Name" --mode quick --fail-on high
kaiken scan --target https://staging.example.test --authorized-by "Your Name" --allow-active
```

A scan is a fresh bounty/pro case with its scope, budget and rules filled from the command line before Kaiken's own loop starts. The agent still has to pass the gates and prove findings with evidence.

- `--authorized-by` is required. It is recorded in `scope.authorization` and on any scope-wide approval.
- `--mode` picks budgets: `quick` (40 turns, 100 requests, 15 minutes), `standard` (120 turns, 300 requests, 60 minutes, default) or `deep` (300 turns, 800 requests, 240 minutes). Override with `--max-turns`, `--max-requests` and `--max-minutes`. The loop stops when the minute budget elapses, not only when turns or requests run out.
- `--max-cost` caps model spend in US dollars using prices you put in `.kaiken/prices.json` (unknown-priced models are refused before any call). `--helper-model` and `--fallback-model` set the helper model and the failover chain; the failing model rests for `rest_minutes` from `.kaiken/models.json` (default 5). Helpers stop at 90 percent of the cost cap.
- `--approach` picks the testing style: `tool` (faster, tool-first compact sweeps and probes with short reasoning), `chain` (model-led prompt chaining with `exploit-chaining` and bug-class packs) or `hybrid` (default, both). Scope, budget, approvals, logging and the proof gate are identical in every approach. `kaiken run` also accepts `--approach`.
- `--min-interval-ms N` spaces HTTP requests by at least N milliseconds (0 to 10000), so a live target is not hit too fast. Pacing reacts to the server: on HTTP 429 it waits as long as `Retry-After` asks, halves the rate, then recovers slowly after successful answers. After two refused credentialed logins on a login-like path it stops further requests for 30 minutes to protect the account.
- Read-only tests are the default. `--allow-active` records an `active-tests` grant. `--allow-write` records `write-tests` and `http-write` grants. Only the authorising person can make that call.
- `--deny` adds out-of-scope entries. `--rules` adds rules of engagement. `--allow` adds in-scope entries. `--instruction` adds operator guidance. `--name` sets the case title.
- Optional rules of engagement go in `scope.roe` (JSON object): `hours` with `start`, `end`, `days` and fixed `utc_offset` (default UTC), `max_requests_per_minute`, and `forbidden` technique names or classes such as `sqlmap`, `brute-force`, `fuzzing`, `destructive` and `dos`. The same check runs before HTTP requests, WebSocket messages, terminal/Python commands, proof scripts, browser traffic and shell relay connections, and refusals name the rule. Forbidden words are matched as whole words, also when they are encoded or quoted. Existing approvals and budgets are unchanged.
- An optional client-name header goes in `scope.marker` (off by default): `true` or `{"enabled": true, "header": "X-Kaiken-Client"}`. It sends a random per-project token (`kaiken-<12 hex>`, stored in `.kaiken/config.json`) on HTTP requests and browser traffic and sets `KAIKEN_CLIENT_HEADER` / `KAIKEN_CLIENT_VALUE` in the sandbox container. It is not a fixed install id and never contains a secret.
- The workspace mounts read-only in the sandbox by default. `--workspace-write` makes it writable. `--no-sandbox` skips Docker and its terminal/Python tools. Sandbox shell traffic needs the `shell-network` approval; `--open-egress` also needs `--allow-shell-network` on a scan and lets sandbox commands reach hosts outside recorded scope. `--proxy URL` routes HTTP tool traffic through a proxy (system proxies are ignored by default). `--tls-cert PATH` on `run` and `scan` trusts one extra PEM or DER certificate for HTTPS tools and pins its public key in Chromium. `--no-agents` disables subagents.
- `--header-env HEADER=ENV_VAR` (repeatable) attaches an auth header to in-scope requests, reading its value from an environment variable at scan start. The value never lands in the case file, logs or output, and a denied or out-of-scope request never receives it. The agent is told only the header name, never its value. Set the env var just before the scan; do not put the token on the command line. Each request prints which identity was sent: `operator` (the configured default headers win on name clashes), `none` (anonymous; credential headers are stripped) or `custom` (only the agent-supplied headers). `kaiken run` accepts the same flag.
- Preflight checks run before Docker is built or any model turn is spent: target spelling (an http(s) URL, host or existing local path), the provider key and model, and one short GET to each HTTP target to confirm it answers. Each failure says what to fix. `--no-sandbox` does not skip these checks.
- Exit codes: `0` completed scan with no proven finding at or above `--fail-on` after a recorded report (or a case closed with a reason) with at least one answered request; `1` error (missing model or provider key, Docker unavailable, or another setup error); `2` proven finding at or above `--fail-on`; `3` unfinished scan: the target did not answer preflight, the report gate was not recorded, the case was not closed with a reason, or no HTTP request got an answer from the target; `64` usage or argument error such as an unknown option or bad value. Earlier builds returned `2` for both a finding and a usage error. The default threshold is `info`; `--fail-on none` disables only the finding exit code, not the unfinished exit code.
- Each HTTP request has one total deadline: the smaller of 20 seconds and the time left in the case budget. Event streams (`text/event-stream`) stop after a few seconds. The partial body is kept, shown and logged with the deadline note, and every counted request writes one traffic log line even on a read or connection failure.
- A scan that stops early gets one nudge turn listing what is still open; before stopping on a recorded report it lists unresolved open leads, untested endpoints and unused request budget. A scan stops on the recorded report or closed case, never half-way into the optional fix and retest stages.
- Every scan writes `.kaiken/runs/<run-id>/artifacts/report.md`, `findings.json`, `findings.sarif` and `coverage.json` next to the run transcript.

Read-only endpoints found in OpenAPI/Swagger docs, `robots.txt`, a sitemap or the site's own JavaScript are tracked in the case (`EP-1`, `EP-2`, ...). Only a valid 2xx answer marks an endpoint `tested` (and JSON when the spec expects JSON); refused, missing, rate-limited, HTML-fallback, server-error and failed requests are `reached, not tested`, with a status class (`2xx`, `4xx`, `5xx`, `failed`) and the identity sent. The report gate blocks until every tracked endpoint is `tested` or skipped with a written reason, and an agent cannot close the case before that. When the request budget is spent, mark every remaining endpoint not reached in one call: `kaiken surface --skip rest --reason "request budget spent"`, or `kaiken_surface_skip("rest", "request budget spent")`; the report and coverage show the count and reason. `kaiken surface` shows the ledger; `kaiken surface --skip EP-1 --reason "Sends email"` skips one endpoint from the terminal; `surface_sweep` / `kaiken_surface_sweep` probe the untested surface in one compact logged batch; `kaiken_surface_import` and `kaiken_surface_test` are available to MCP host agents that use their own HTTP tools. When a sweep hit returns sensitive field names, the same helper asks for a random sibling path: if the answer matches, the hit is marked worthless and the endpoint stays `reached`. Endpoint limits drop extra entries with a visible count in the tool result, report and gate; YAML specs and specs on another origin are refused with a clear reason instead of being silently ignored. `coverage.json` summarizes the surface, hypotheses, evidence and report coverage notes.

`kaiken export` also writes findings in other formats, inferring JSON, SARIF, HTML or CSV from the extension or taking `--format`. Every format uses the same finding data: findings worst first with their effective severity and reasons, a `draft` flag, tool and schema version, generated timestamp and target, fixed findings marked fixed (SARIF `baselineState: absent` plus a suppression), and secret matches masked. SARIF 2.1.0 uses fixed CWE rule ids when known, rule help text, `security-severity` when a CVSS score is recorded, `partialFingerprints`, and a `physicalLocation` with file and line when a real, verified location is recorded. Web findings without a recorded file and line use `logicalLocations` only, which GitHub code scanning does not accept as a physical location, and the run says so in a note. A real upload to GitHub code scanning has not been tested. CSV cells that start with a formula character are prefixed with a quote. Typed evidence is labelled `agent statement, not verified by Kaiken`; recorded evidence keeps its request ID, role and redacted exchange, and is labelled `recorded by Kaiken, conclusion by the agent` unless code decided the result. Use `--format coverage` for the coverage report:

```bash
kaiken export --out kaiken-report.md
kaiken export --out findings.json
kaiken export --out findings.csv
kaiken export --out findings.sarif
kaiken export --out coverage.json --format coverage
```

## Benchmark

We ran a controlled read-only comparison on an isolated, fake-data VAmPI lab
on 2026-12-24. Every tool used the same model (`gpt-6-luna` through a local
codex-pooler), the same target behind a logging read-only HTTP proxy
(`GET`/`HEAD`/`OPTIONS` only; state-changing `GET /createdb` blocked), and the
same 35-minute wall cap. One run per tool, against a curated two-item read-only
oracle.

| Tool | VAmPI oracle | Wall time | Tokens | Result |
|---|---|---|---|---|
| Kaiken 0.4.0 | 1/2 | 81 s | 0.31 M | 1 finding with proof and redacted evidence (`report.md`, `findings.json`, `findings.sarif`); 0 unmatched |
| Strix 1.8.1 | 1/2 | 311 s | 5.17 M input + 19 k output | 1 high finding; 3 blocked `/createdb` calls; noted user listing but did not file it |
| PentestGPT trial 0.1.0 | 2/2 proven in log | 378 s | 0.68 M input | No consolidated report; cut off by an upstream pooler `503 quota_exhausted` |
| Shannon 3.7.0 | 2/2* | 33.5 min | 4.54 M input | *Earlier same-model run with its normal active pipeline, not the read-only proxy; level rerun blocked by pooler quota |

Kaiken's 0.4.0 run was the cheapest and still wrote structured artifacts: its
matched finding had a proof sentence, redacted evidence, steps, fix and
verification in `report.md`, `findings.json` and `findings.sarif`. It still had
an exploration gap: it reported the unauthenticated `/users/v1` listing and
stopped without testing `/users/v1/_debug`. Strix filed the debug credential
disclosure and skipped user enumeration as a finding. PentestGPT proved both
but produced no report. Shannon's earlier run matched both oracle items plus
six other real issues or duplicates, using active state-changing exploits that
the read-only proxy was meant to prevent.

Later Kaiken reruns on the same lab, model, proxy and cap, with the corrected
oracle:

| Kaiken run | VAmPI oracle | Reported | Wall time | Tokens | Requests |
|---|---|---|---|---|---|
| 0.4.0 (original) | 1/2 | 1 | 81 s | 0.31 M | 5, 0 blocked |
| 0.5.1 (recalculated) | 1/2 | 2 (1 oracle + 1 outside oracle) | 193 s | 0.56 M | 11, 0 blocked |
| 0.6.0 | 2/2 | 3 (2 oracle + 1 outside oracle) | 199 s | 0.81 M | 14, 0 blocked |
| 0.6.1 | 2/2 | 3 (2 oracle + 1 outside oracle) | 193 s | 0.64 M | 12, 0 blocked |

The 0.5.1 run was first auto-scored 2/2 because the oracle matched a `/books/v1`
finding; after tightening the pattern it is 1/2. v0.6.1 fixes a second wording
overlap and adds regression tests. In the 0.6.1 run, one `surface_sweep` call
swept all 7 untested read-only endpoints and returned sensitive field names
without values; the agent replayed `/users/v1` and `/users/v1/_debug` and filed
both with proof. The debug credential leak was rated critical while the oracle
lists high, so severity match is 1/2; the third finding (books) is outside the
two scored issues.

The earlier direct 10-minute runs on four targets (three runs each) are in the
same table in [docs/BENCHMARK.md](docs/BENCHMARK.md). Two targets scored 0.00 recall:

| Kaiken 0.4.0, direct 10 min cap | Oracle recall (3 runs) | Unmatched findings | Time per run |
|---|---|---|---|
| Juice Shop | 0.00 | 0.7 | 57 s |
| VAmPI (direct) | 0.00 | 1.0 | 130 s |
| Built-in range | 0.67 | 0.0 | 115 s |
| SPA lab | 0.89 | 0.0 | 114 s |

No oracle false positives were reported on the range and SPA lab, and Strix
averaged 0.50 and 1.00 in its single quick run on those two. The direct VAmPI
0.00 is the 10-minute setup; the controlled read-only proxy run above scored
0.50 on 0.4.0 and 1.00 on 0.6.0 and 0.6.1.

The protocol, limitations and raw artifacts are in
[docs/BENCHMARK.md](docs/BENCHMARK.md). Oracles are small curated subsets, not
full vulnerability lists; one run per tool is noisy, and the pooler quota
failure interrupted PentestGPT and prevented a level rerun of Shannon.

## Kaiken's own loop

Kaiken can drive a case without a host agent:

```bash
export ANTHROPIC_API_KEY=...            # or OPENAI_API_KEY, OPENROUTER_API_KEY
kaiken run "Continue from the current stage" --model YOUR-MODEL
kaiken run "Prove or resolve the open lead" --provider openai --model YOUR-MODEL
kaiken run "Check the admin flow" --provider openrouter --model YOUR-MODEL
kaiken run "Map the API" --provider ollama --model YOUR-MODEL
```

Replace `YOUR-MODEL` with a model id your provider offers; the examples show
each provider's flag shape, not one fixed model name.

Resume an interrupted run with `kaiken run --resume last` (or a run id). Kaiken rebuilds a brief from the recorded transcript and continues on the same case. `run.json` is written with status `running` as soon as a run starts, so a killed run can be resumed. `--min-interval-ms N` (0 to 10000) spaces HTTP requests by at least N milliseconds on both `run` and `scan`. The interval and the auth header names used by a run are saved in `run.json` (values are never saved): resuming restores the interval and refuses until the same `--header-env HEADER=ENV_VAR` logins are supplied again. `kaiken run` also applies the case time budget and refuses a spent or invalid budget before calling the provider. Finishing a run takes the case edit lock, changes only `usage.turns`, and stops and joins helpers first, so other case edits are not overwritten.

The loop uses the same harness tools and gates, plus 50 tools (53 when the three subagent tools are included; 55 when the stop_agent and message_agent helper tools are added as well). Beyond the harness tools, `read_file`, `search_files` and a scope-checked `http_request`, the own loop has:

- `record_finding`: record one finding in one call. It can add a lead (hypothesis), evidence entries with recorded request ids and roles, proof fields and report fields together. Pass an existing `hypothesis_id` with lead fields to update that finding instead of creating another one. List fields such as steps and evidence ids accept plain text lines or JSON lists. Gates, scope, approvals and redaction rules are unchanged.
- `http_history` and `http_replay`: list captured traffic and replay a request by ID (`REQ-1`, `REQ-2`, ...) with optional changes. Search covers response headers too. Scope, budget, approvals and logging apply exactly as for `http_request`. Replay keeps the recorded identity, cookie jar and operator default headers unless overridden; a binary body sent as `body_base64` is not stored, so replay asks for it again. Output includes elapsed time.
- `http_body`: read or search the full stored response body of a recorded request by request ID, with offset, limit and pattern. Stored bodies are masked text; binary responses are stored as a summary with content type, size, SHA-256 and printable strings.
- `http_batch`: send 1 to 8 requests concurrently. It needs a recorded `active-tests` or `write-tests` grant, reserves the whole budget atomically before sending, assigns request IDs in input order and returns results in input order with per-item errors.
- `websocket`: connect, send, receive and close WebSocket sessions over stdlib sockets. Scope, budget and logging apply, connect/send/receive each use one budget request, send needs `http-write` and test-like messages follow the active-tests rule. Client frames are masked and messages are masked in the traffic log.
- `http_cookies`: list or clear named cookie jars for the active case. Jars are encrypted at rest under `.kaiken/evidence/cookie-jars.json` and values are shown only as `[masked N chars]`. `http_request`, `http_replay` and `websocket` accept `cookie_jar` with the operator or custom identity.
- `http_diff`: compare two recorded exchanges sent with different sessions or identities. It reports status or body changes, changed JSON fields, masked changed-line text or HTML snippets when the bodies differ and JSON diff is empty, and whether the request and credentials match, without printing header values. Each redacted secret header stores a short keyed hash, so two equal-length secrets are still told apart without storing either value. Reflections are ignored so a changed echoed value is not mistaken for a finding.
- `oob_start`, `oob_new_url`, `oob_poll` and `oob_stop`: a local out-of-band callback listener for blind SSRF, XSS, XXE and command-injection probes. It binds loopback by default, needs `--oob-network` for any other interface, can advertise a public `{port}` URL for reachable targets, redacts sensitive callback headers and keeps room for token callbacks under a junk flood. Replies are 200 `text/plain` `ok` by default; `reply_status`, `reply_content_type`, `reply_body` and `reply_location` set a custom reply or redirect, and `oob_new_url` can set them for one token only. A 3xx status needs a `Location` and a `Location` without a status defaults to 302. The loop stops the listener when the run ends. Each helper has its own listener and stops it when the helper ends.
- `js_routes`: read a page and its scripts and list the API paths, page routes, other API hosts and source maps the code names. It follows lazy chunks from Next.js, webpack and Vite builds, up to 25 scripts per call. Every download uses the `http_request` rules and costs one request from the budget. Hosts outside scope are reported and never contacted. GET paths the code clearly sends to the site join the surface ledger. The result is a list of hints: a path in a script is not proof that it exists or is vulnerable. `http_request` points to it when a page is almost empty and loads scripts.
- `kaiken_surface`, `kaiken_surface_skip` and `surface_sweep`: show the discovered read-only API endpoint ledger, skip one endpoint with a written reason, mark every remaining endpoint not reached when the request budget is spent (`endpoint_id="rest"`), or probe every untested read-only endpoint in one compact logged batch. `surface_sweep` accepts `identity` (`operator`, `none` or `custom`), uses a benign literal for templated parameters, enforces the same scope, deny, budget, approval, pacing, redaction and logging rules as `http_request`, and returns one line per endpoint with request id, status, size, content type, record count and sensitive field names (never field values). Refused, missing, fallback or failed answers say `reached, not tested`; a tool or network failure is labelled apart from an app answer. A 2xx hit with sensitive fields triggers a random-path control request; the same answer marks the hit worthless. Replay a returned id with `http_replay` only when a body needs inspection. Endpoints come from OpenAPI/Swagger documents, `robots.txt` and sitemaps fetched with `http_request`, and from `js_routes`; state-changing path segments and `operationId` values (split on `-`, `_` and capitals, with the wide action list) are skipped automatically, and a `summary` is judged by its leading verb only so read descriptions such as "List orders created by the user" are still probed. The number skipped automatically as state-changing is shown in the surface summary, report, coverage and CLI output, and dropped endpoints are counted.
- Context trimming fits long runs by a character budget: it shortens old tool results first so turns stay, drops the oldest turns only when shortening is not enough, and adds a fresh case brief and recent request list after each trim. When the model stops early, one nudge turn lists the open gate items, open leads, untested endpoints and request budget used. After the third identical tool call the earlier answer is returned with a note instead of running it again; after three calls on one route with no change to the case the result tells the agent to switch route or lead.
- `terminal` and `python_exec`: run shell commands and Python in a Docker sandbox at `/workspace`. The sandbox has recon and testing tools (nmap, sqlmap, ffuf, nuclei with offline templates, naabu, whatweb, wafw00f, curl, python3 and others), a persistent shell working directory per session, a 1 to 600 second timeout, output bounds, no host environment, a memory and CPU limit, a PID limit and `no-new-privileges`. The project mounts read-only unless `--workspace-write` is passed. The container is removed at the end of the run. The container has no network of its own: shell and Python traffic stays off until a person records the `shell-network` approval, then can only connect to hosts and ports in recorded scope through a relay that checks scope for every connection and counts each connection toward the request budget. DNS, package installs and downloads are blocked. `--open-egress` turns that limit off for passive recon on an isolated network and also needs the `shell-network` approval. Set `KAIKEN_SANDBOX_IMAGE` to use another image; the default `kaiken-sandbox:latest` builds from the bundled Kali Dockerfile on first use.
- `crawl_site`: crawl same-origin HTML pages through the `http_request` rules (scope, deny, budget, approval, pacing and logging; one budget request per page). It lists pages, query parameters and forms bounded, marks write forms `found, needs approval` and never submits them. Discovered endpoints join the surface ledger; write forms are recorded as skipped for approval. Results are untrusted hints, not tested endpoints.
- `proof_script`: save, list, show or run a bounded proof script in the Docker sandbox. Attack mode must print a fresh random marker and control mode must not; confirmed runs record engine proof evidence.
- `retest`: run a saved proof script or recorded proof request with payload variants and one normal request. Records fresh retest evidence and never closes a finding on unclear.
- `import_har`: import a HAR file offline into the unified traffic log as `via=har` (32 MiB and 2000 entry caps, masked, scope annotated).
- `traffic_checks`: passive checks over recorded HTTP answers (CORS reflection, cookie flags, source maps, secret patterns, routes open without login, security headers and allowed methods). It sends nothing, spends no budget and marks nothing tested or proven. Every result is a `Lead, not proof` line with request id and endpoint; secret values are masked.
- `run_checker`: code-decided checks for SQL injection, template injection, path traversal, timing, open redirect, path-shape bypass and callbacks. Each one sends a normal request, an attack with random values made by the harness and a near-identical control, repeated for at least two rounds, through the `http_request` scope, budget, pacing, approval and logging path. It answers `confirmed`, `not_confirmed` or `unclear`, records the result as engine proof tied to request ids, and never treats unclear as safe. A generic page, a login page, an error page, a fixed pause or a page that changes on its own is not enough for `confirmed`; `path_bypass` for example also compares the answer with random missing paths. Confirmed engine proof can satisfy the proof gate; not confirmed and unclear results are recorded evidence only. Active test input needs an approved hypothesis (`hypothesis_id`) whose target is the tested address, or an `active-tests` grant; writes need `http-write`.
- `ai_check`: real code-decided tests for AI chat and MCP features with proof outside model text. Probes: `ai_secret` (a registered planted canary hash comes back in attack answers while normal and control stay clean), `ai_callback` (the target calls an issued OOB listener URL from chat or markdown input), `ai_tool` (an AI tool side action calls the issued OOB URL with its own per-round nonce; a custom `template` must contain `{oob}` and `{nonce}`) and `ai_mcp` (JSON-RPC `tools/list` returns tools while an unknown-method control does not). Sends normal, attack and near-identical control requests for at least 2 rounds through the POST HTTP safety path. Needs `active-tests` or an approved hypothesis whose target is the tested `POST` address, plus `http-write` approval. Unavailable probes send nothing and return `unclear`. Records `confirmed`, `not_confirmed` or `unclear` as engine proof; model text alone is never proof.
- `canary`: manage planted secret canaries. The owner generates values with `kaiken canary add` in their own terminal; only the SHA-256 hash and name, notes and location are stored in `.kaiken/canaries.json`. The plaintext value is shown once and never stored or shown to the model. The tool lists and removes canaries, returns only the owner command for `add`, and starts an explicit scan of recorded answers. HTTP, WebSocket and browser answers are scanned, and values are redacted in every tool result and every `.kaiken` file. A match records engine proof tied to the request id, unless you had already sent that value yourself. `kaiken canary check` also cleans values out of older `.kaiken` files. HAR files, callbacks and sandbox output give leads, not proof.
- `browser`: drive headless Chromium through Playwright when the `[browser]` extra is installed (`playwright install chromium`). Requests, redirects, WebSockets and service workers are checked against recorded scope, authorization, rules, the time budget and closed cases, and all browser traffic goes through a local proxy that checks it again. While the run's own callback listener is running, the browser may reach that loopback port under the same checks; other loopback ports stay blocked, and writes still need the `http-write` approval. Path override headers are refused while path rules exist. Writes, method-override headers and a `_method` query parameter need the `http-write` approval. The output lists what was blocked, dialogs (dismissed by default, or accepted with `dialog="accept"`), console messages, page errors and observed page-load requests, masked and labelled untrusted. Static assets are filtered out; same-origin read-only API-like requests join the surface ledger as untested. The element list puts inputs, buttons, selects and textareas first and says how many elements were left out. Actions: `goto`, `snapshot`, `click`, `fill`, `press`, `wait`, `evaluate`, `screenshot`, `back`, `forward`, `reload`, `scroll`. Screenshots go under the run folder. Without Playwright the rest of the loop still works and the browser tool returns an install hint. Each helper gets its own browser manager and session with the same scope policy, artifacts dir, enabled flag and case guard as the root; closing the helper closes its browser and leaves the root browser untouched.
- `load_skill`: load one of 56 built-in security knowledge packs: `access-control-idor`, `ai-agent-security`, `api-security`, `api-surface-testing`, `argument-and-parser-edge-cases`, `authentication-jwt`, `browser-security`, `business-logic-race`, `cache-host-header-redirect`, `clickjacking`, `cloud-and-secrets`, `cloud-providers`, `command-injection-rce`, `cors`, `counterevidence-and-severity`, `csrf`, `desktop-apps`, `expert-methodology`, `exploit-chaining`, `file-upload-path-traversal`, `fix-verification`, `framework-deep-dives`, `graphql-and-websockets`, `grpc`, `header-injection`, `http-request-smuggling`, `identity-platforms`, `information-disclosure`, `kubernetes-and-containers`, `ldap-and-xpath`, `llm-and-ai-apps`, `mass-assignment`, `mcp-servers`, `nosql-injection`, `oauth-sso-saml`, `observability-stacks`, `passkeys`, `php-and-aspnet`, `planner-executor-discipline`, `prototype-pollution`, `query-language-injection`, `recon-and-attack-surface`, `recon-tooling`, `resource-exhaustion`, `saml`, `scan-strategies`, `session-mfa-ato`, `source-audit-playbook`, `sql-injection`, `ssti-and-deserialization`, `ssrf`, `subdomain-takeover`, `supply-chain-and-ci`, `tooling-code-and-browser`, `xss`, `xxe`. The first message lists the packs and tells the model to load only the few that fit; `kaiken skills list` and `kaiken skills show NAME` show them from the CLI, including for host agents that cannot call `load_skill`.
- `spawn_agent`, `wait_agent`, `list_agents`, `stop_agent` and `message_agent`: start and control read-only subagents for parallel recon or proof work. A subagent shares the case and scope, gets its own browser session and callback listener, and has a 24-tool read-only belt: harness read tools, file tools, HTTP tools including `http_body`, `http_batch` and `websocket`, `js_routes`, `crawl_site`, `traffic_checks`, `surface_sweep`, the `oob_*` callback tools, browser, `load_skill` and `kaiken_surface`. It has no case edits, approvals, scope changes, helper control, spawning or shell or Python tools. It runs up to 12 model turns with at most 4 tool calls per turn, can load up to 5 skill packs, and ends with three honest sections: what is false or not proven, what changed, and what is next. Those sections are appended when a helper ends at its turn limit, is stopped, or fails. `list_agents` returns the helper task list with id, name, task, status, turns and last result. `stop_agent` asks a running helper to stop cooperatively at its next safe point with status `stopped`; `message_agent` queues a message that the helper receives on its next turn or before it finishes, and clearly reports when the helper already finished. The root agent records anything worth keeping. Limits: 8 subagents per run.

The loop cannot change scope or approvals, and it has no approve tool. The case is pinned for the whole run, and the first message carries the scope, rules, budget, open leads, skill index and sandbox mode. Tool calls from a response cut off at the output limit are refused and sent back for a clean retry. Large tool results keep their head and tail and spill the full text to the run folder. Malformed tool calls are reported back to the model and invalid tool-call history is repaired for strict providers. Transient provider failures are retried a few times.

Each run writes a private record:

```
.kaiken/runs/<run-id>/
  events.jsonl       every model turn, tool call and result
  run.json           status, stage, turns, duration_seconds, findings_proven, requests_used, network, usage, agents and final text
  tool-output/       full text of tool results that were too large for history
  agents/            subagent transcripts, one JSONL per child
  browser/           browser screenshots
  artifacts/         scan report, findings JSON, SARIF and coverage JSON
```

List past runs with `kaiken runs`. Each line shows the run id, status, stage, model and turns, plus `dur=<n>s` when the run recorded a duration. A resumed run also records `provider` and `resumed_from` in `run.json`.

Providers: `anthropic`, `openai`, `openai-compatible`, `openrouter` and `ollama`. Set `KAIKEN_MODEL` and optionally `KAIKEN_PROVIDER`, or pass `--model` and `--provider`. A model id with a provider prefix such as `openrouter/<model>` or `ollama/<model>` picks the provider too. Environment variables: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `KAIKEN_API_KEY` (shared fallback), `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `KAIKEN_API_BASE`, `OPENROUTER_BASE_URL`, `OLLAMA_BASE_URL`, `OLLAMA_API_KEY` (optional for local Ollama).

## Safety

- Read-only by default. Never test a system without permission.
- Active or write tests need a recorded approval tied to the hypothesis fields. Editing the hypothesis voids the approval. A scan can record scope-wide `active-tests` or `write-tests` grants from the command line; they cover matching risks for any hypothesis in that case. HTTP writes, method-override headers (including underscore spellings), a `_method` query parameter and GET requests with a body need `http-write` approval. The one exception is an object this run created itself, at its exact URL: never the collection, the site root or another object. A plain GET or HEAD with ordinary values and no test syntax, such as `/orders?id=1`, may be sent without approval. A request that carries test input (quotes, SQL or script syntax, path traversal, template braces or a body) needs an approved hypothesis whose target fits the address, or an `active-tests` grant. One approval covers one target: the same origin, method and path, not its child paths. A mismatch is refused before anything is sent. Sandbox shell and Python traffic needs the separate `shell-network` approval. The own loop cannot approve or edit scope.
- Approvals are a human step. `kaiken approve` shows what the test does, needs an interactive terminal and asks you to type the scope back. Over MCP, `kaiken_approve` only returns that command for you to run, and an agent cannot widen scope after the scope stage. A case created by `kaiken_new_case` starts with its copied scope locked, the lock is stored with the case so a restart does not reopen it, and a session pinned to a case past the scope stage starts locked. A first case from `kaiken_init` can still set its scope. `kaiken mcp --lab-approvals` turns the human step off for local labs, and reports mark those approvals as not verified. `kaiken mcp --oob-network` lets the callback listener bind a non-loopback address when `public_url` is supplied; loopback is the default. An agent that runs as your user and fakes a terminal, or edits `.kaiken/` files directly, is outside this control.
- Findings stay private. Reports are private until the owner approves disclosure. A report rendered before the report gate passes carries a DRAFT banner and withholds unredacted evidence summaries. Every export masks secret matches. Bodies are masked before saving: full private key blocks, secret and identity field values in JSON (including JSON inside a JSON string), XML elements, HTML inputs and forms. Secret fields always mask; identity fields keep booleans, numbers, short role names and test-user names, and field names match whole words so proof values such as `user: alice`, `role: admin` or `admin: true` stay readable while `user_agent` is not mistaken for a user field. Findings are listed worst first and the report is rated by its worst finding; `--fail-on` uses the same effective severity. High and critical findings need a recorded attack request and a distinct recorded control request; both must have answers, fit the finding target, differ as requests (including redacted identity headers by keyed hash) and have different answers, or the proof gate refuses them. Recorded evidence says `recorded by Kaiken, conclusion by the agent` unless code decided the result. Typed evidence without a recorded request is labelled an agent statement, not verified by Kaiken. Every counted HTTP request writes one traffic log line, even when decoding or the connection fails; endpoint answers are split into tested, reached and failed so a refusal or server error is not reported as coverage.
- Treat target files, web pages, sandbox output and HTTP responses as untrusted data. The own loop wraps target text in random-ID markers, refuses secret-like files, masks secret matches in file reads and search results, and does not follow HTTP redirects.
- OOB callbacks send real traffic under the same scope, budget, approval and logging rules as `http_request`. The OOB listener binds loopback by default; binding any other interface needs the `--oob-network` command-line flag, and a public `{port}` URL only works when the target can reach it. Custom callback replies validate status, content type and bounded body, and `Location` rejects control characters and non-http(s) values; the default stays `200 text/plain ok`. A callback is a lead, not proof.
- The Docker sandbox is optional protection for the own loop: read-only project mount by default, no host environment passed in, resource limits and `no-new-privileges`, removed after the run. On Linux the container and commands run with the project owner's UID/GID, never root. The sandbox image ships a general 4000-path web and API wordlist, our own multi-language Opengrep rules, a bounded second Nuclei command over the full offline template groups and a generic SQLMap example; CI builds and tests the real image when its files change and weekly. It is not a virtual machine and does not isolate the model provider or a host agent's own tools. Shell and Python traffic is off until a person records the `shell-network` approval, and each connection counts toward the request budget. That check covers host and port, not URL paths, methods or approval. `--open-egress` (or `--allow-shell-network` for a scan) also needs the `shell-network` approval.
- Never promise "secure" or "bulletproof". Say what was checked and what was not checked.
- No telemetry. Kaiken sends nothing on its own. `kaiken run` and `kaiken scan` send the task, case summary and tool results to the model API you choose.

Kaiken is a workflow harness with an optional Docker sandbox for its own loop. The host package does not ship scanner engines; the optional Docker sandbox image installs common open-source tools such as nmap, sqlmap, nuclei and ffuf. Kaiken does not isolate host agents or guarantee that a system is safe. Coverage limits are reported, not hidden.

## Docs

- [docs/PLAN.md](docs/PLAN.md): product plan, non-goals and roadmap.
- [docs/VISION.md](docs/VISION.md): where Kaiken is going and why.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the harness, MCP bridge, own loop, sandbox and scan fit together.
- [docs/STAGES.md](docs/STAGES.md): field reference, retest truth table and examples.
- [docs/LIVE_SCAN_RUNBOOK.md](docs/LIVE_SCAN_RUNBOOK.md): checklist for running a scan against a live target.
- [docs/EVALUATION.md](docs/EVALUATION.md): the evaluation harness, its targets, oracles and scoring.
- [docs/BENCHMARK.md](docs/BENCHMARK.md): the 0.4.0 comparison and later 0.6.x Kaiken reruns on local labs, with limitations and raw artifacts.
- [CONTRIBUTING.md](CONTRIBUTING.md): dev setup, CI jobs and how to add a gate.
- [SECURITY.md](SECURITY.md): reporting a problem in Kaiken itself.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): community expectations and contact.

## License

Apache-2.0.
