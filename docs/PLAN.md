# Product plan

Status: v0.3.0 alpha, 2026-12-24. The harness core, CLI, MCP bridge, host
installers, own agent loop, autonomous scan, Docker sandbox, optional browser,
built-in skill packs, read-only subagents, one-command setup, an offline doctor
check, run metrics, context compaction, resume, request pacing, a local
vulnerable range, reports and tests are in this repo. See [VISION.md](VISION.md)
for direction.

## Problem

Coding agents can find plausible bugs quickly. Left alone they also overstate
leads, skip permission and scope, write reports without proof, and call a
payload that stopped working a fixed vulnerability. People learning security
get little coaching from a bare chat box. Professionals repeat the same case
bookkeeping in every session and lose it when they switch tools.

Gotiq addresses the method, not the model: one private case, eight gated stages,
safe tools, and a bridge that lets Claude Code, OpenCode, Codex, Cursor, Gemini
CLI, GitHub Copilot, Windsurf and Gotiq's own loop drive the same record.

## Who it is for

- **Learners:** guided mode explains why each stage matters, the habit of a top
  engineer and common mistakes. Gates stop them from reporting a guess.
- **Engineers testing their own software:** engineer track ends with a proposed
  fix and a property-based retest.
- **Bug bounty testers and lab users:** bounty track ends with a private report
  and a reusable lesson; fix and retest are optional.
- **Autonomous runs:** `gotiq scan` sets up a fresh authorised case and lets the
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

- Pure-stdlib Python package `gotiq` with a `gotiq` CLI.
- 8-stage playbook with 26 gate checks in code, two tracks, two modes.
- Private case store under `.gotiq/` with atomic writes, cross-thread and
  cross-process edit locks, audit trail, symlink and junction refusal, corrupt
  case skipping and reserved harness fields.
- MCP server with 19 tools including `gotiq_case`; harness errors returned as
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

- **Autonomous scan:** `gotiq scan` creates a fresh bounty/pro case from
  targets, `--authorized-by`, budgets, deny rules and rules of engagement, then
  runs the own loop. Modes `quick`, `standard` and `deep` set turns, request
  and time budgets. Exit codes: 0 clean, 1 error, 2 finding at or above
  `--fail-on`. Scan folders get `report.md`, `findings.json` and
  `findings.sarif` artifacts.
- **Docker sandbox:** `terminal` and `python_exec` run in a Kali image built
  from the bundled Dockerfile. Read-only project mount by default, writable
  only with `--workspace-write`, no host environment, memory/CPU/PID limits,
  `no-new-privileges`, persistent shell working directory per session, removed
  at the end of the run. `gotiq sandbox status|build` checks or builds the
  image. `--no-sandbox` skips Docker.
- **Optional browser:** Playwright Chromium behind the `[browser]` extra. Each
  request is checked against the recorded scope and aborted when out of scope.
  Snapshots, clicks, forms, keys, waits, evaluate, screenshots, history and
  scroll. Screenshots stay under the run folder.
- **Skill packs:** 12 original knowledge packs under `src/gotiq/data/skills/`
  loaded by the own-loop `load_skill` tool; listed with `gotiq skills`.
- **Read-only subagents:** `spawn_agent`, `wait_agent` and `list_agents`. Up to
  8 children per run, 12 turns each, 4 tool calls per child turn, up to 5 skill
  packs each. Children share the case, sandbox and browser, cannot edit the
  case or spawn, and leave a JSONL transcript under the run folder.
- **Traffic history and replay:** own-loop HTTP entries get request IDs
  (`REQ-1`, `REQ-2`, ...). `http_history` filters traffic; `http_replay` repeats
  a request with changes under the same scope, budget, approval and logging
  checks.
- **Scope-wide scan grants:** `active-tests` and `write-tests` approvals recorded
  only by `gotiq scan --allow-active` / `--allow-write`; `write-tests` covers
  active and write risks and also records `http-write`.
- **Exports:** Markdown report, findings JSON, CSV and SARIF 2.1.0 through
  `gotiq export`, the `Harness.export` API and scan artifacts.
- **More providers:** `openai-compatible`, `openrouter` and `ollama` aliases,
  provider-prefixed model ids, shared `GOTIQ_API_KEY` fallback and `fork()` for
  subagents.
- **More hosts:** installers for Cursor, Gemini CLI, GitHub Copilot, Windsurf
  and the universal `.agents/skills` folder, plus a repo-level
  `skills/gotiq/SKILL.md` for `npx skills add MantakaMahir/gotiq-harness`.
- 114 tests, ruff, mypy and CI on Python 3.11, 3.12 and 3.13.

## What v0.3 adds

- **One-command setup:** `gotiq setup` creates the first case and connects every
  coding agent it detects, reusing the safe installer. It is idempotent, keeps an
  existing case and host config untouched, and `--dry-run` shows the plan and
  writes nothing.
- **Offline doctor:** `gotiq doctor` is a read-only, offline health check. It
  reports the interpreter, the case, whether `.gotiq/` is git-ignored, and
  whether a provider key, Docker and the sandbox image are present. It reports
  only whether a provider variable is set, never its value. `--json` for CI.
- **Run metrics:** each run records `duration_seconds`, `findings_proven` and
  `requests_used` in `run.json`, plus `provider` and `resumed_from` where they
  apply. `gotiq runs` shows `dur=<n>s` for recorded durations.
- **Context compaction:** long own-loop runs trim old tool-result turns to fit
  the context window, keeping the preamble and the newest turns and noting that
  earlier turns were compacted. The case file stays the source of truth.
- **Wall-clock time budget:** the own loop stops when the minute budget elapses,
  not only when turns or requests run out, and records a budget stop in
  `run.json`.
- **Resume:** `gotiq run --resume last` (or a run id) rebuilds a brief from a
  recorded run and continues on the same case.
- **Request pacing:** `--min-interval-ms N` on `run` and `scan` spaces HTTP
  requests by at least N milliseconds (0 to 10000), shared across subagents.
- **Local vulnerable range:** `python -m gotiq.range` serves five known holes
  (IDOR, auth bypass, SSRF, a business-logic flaw and information disclosure) on
  loopback only, with `vulnerable`, `fixed` and `weak` modes, and never makes an
  outbound call. An end-to-end test scans it from an authorised scope, proves a
  finding and checks the result.
- **Docs refresh:** README, this plan and `AGENTS.md` brought up to v0.3.
- 328 tests, ruff, mypy and CI on Python 3.11, 3.12 and 3.13.

## What Gotiq is not

- Not a scanner engine bundle. It does not ship SAST, dependency or network
  scanning engines; the model uses recon and testing tools inside the sandbox.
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
- Request/response diffing and search in the captured traffic log.
- Independent model reviews of the harness design and code before a 1.0 tag.

### Research questions

- Does guided mode help a learner pass gates with fewer hints than a bare chat?
- Does property-based retest catch weak patches that a payload-only retest
  marks as fixed? The local range should include at least one weak patch.
- Which tool output bounds keep runs within context while preserving proof
  details?
- How often do host agents skip calling `gotiq_approve` unless the MCP tool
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
