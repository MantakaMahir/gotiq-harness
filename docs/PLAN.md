# Product plan

Status: v0.1.0 alpha. The harness core, CLI, MCP bridge, host installers, own
agent loop, docs and tests are in this repo.

## Problem

Coding agents can find plausible bugs quickly. Left alone they also overstate
leads, skip permission and scope, write reports without proof, and call a
payload that stopped working a fixed vulnerability. People learning security
get little coaching from a bare chat box. Professionals repeat the same case
bookkeeping in every session and lose it when they switch tools.

Gotiq addresses the method, not the model: one private case, eight gated stages,
safe tools, and a bridge that lets Claude Code, OpenCode, Codex or Gotiq's own
loop drive the same record.

## Who it is for

- **Learners:** guided mode explains why each stage matters, the habit of a top
  engineer and common mistakes. Gates stop them from reporting a guess.
- **Engineers testing their own software:** engineer track ends with a proposed
  fix and a property-based retest.
- **Bug bounty testers and lab users:** bounty track ends with a private report
  and a reusable lesson; fix and retest are optional.
- **Host agents:** the skill and MCP server give any MCP-capable host the method
  without embedding the gate rules in a prompt.

## Principles

1. **Scope first.** No target is touched until permission, in-scope entries,
   budget and rules are recorded.
2. **Proof or no report.** A report points to a proven hypothesis with linked,
   redacted evidence. Honest negative results are first-class.
3. **Read-only by default.** Active, write and state-changing tests need a
   recorded approval that names the approver and is tied to the current
   hypothesis fields.
4. **Verify the property, not the payload.** `not_reproduced` requires the old
   proof of concept to fail and the security property to pass.
5. **One case, many hosts.** The case file is the source of truth. Switching
   assistants loses nothing.
6. **Rules in code.** Gates, reservation of fields and tool policies are
   enforced by the harness, not only asked for in a prompt.
7. **Small trusted core.** Standard library by default, one optional dependency
   for MCP, private files, no telemetry.

## What v0.1 ships

- Pure-stdlib Python package `gotiq` with a `gotiq` CLI.
- 8-stage playbook with 26 gate checks in code, two tracks, two modes.
- Private case store under `.gotiq/` with atomic writes, cross-thread and
  cross-process edit locks, audit trail, symlink and junction refusal, corrupt
  case skipping and reserved harness fields.
- MCP server with 19 tools including `gotiq_case`; harness errors returned as
  `ToolError` with exact blockers; case listing, creation and switching.
- Host installers for Claude Code, OpenCode and Codex: skill file plus
  project-scoped MCP config, atomic merge that keeps extra keys, refusal on
  invalid config or symlinks and junctions.
- Own agent loop with Anthropic Messages and OpenAI Chat Completions adapters:
  pinned case, case brief with scope and open leads, retries, malformed
  tool-call recovery and history repair, per-turn call limit, truncated-response
  tool refusal, head/tail output bounding with spill-to-disk, run transcripts
  and summaries.
- Scoped own-loop tools: paged `read_file` with secret-name and secret-pattern
  blocking, secret-blocking `search_files`, and `http_request` with normalized
  URL scope checks, `scope.authorization` and `scope.rules` gates, path and
  host deny rules, strict headers, hypothesis-id approval checks, budget/time
  enforcement, write approval, no redirects and traffic logging for failures
  too.
- Docs, 70 tests (harness, gates, CLI, install, tools, providers with a local
  mock server, loop, MCP client), ruff, mypy and CI.

## What v0.1 is not

- Not a scanner or a fleet of autonomous scanners. It does not bundle SAST,
  dependency or network scanning engines.
- Not a sandbox. It does not isolate the target or the model. The own loop has
  no shell; host agents may have their own tools.
- Not a hosted service, dashboard, billing product or telemetry pipeline.
- Not a claim that any tested system is safe. Coverage limits are reported, not
  hidden behind a "secure" label.
- No accuracy, speed or benchmark claims until they are measured and published
  with the method.

## Roadmap

### 0.2 Knowledge packs and loop endurance

- Add short reference packs (OWASP categories, common frameworks, retest
  patterns) loaded on demand by the own loop, in the spirit of Strix skills.
- Context management for long own-loop runs: trim or summarize old tool results
  while keeping the first task and recent turns.
- Resume or continue a recorded run from its transcript.
- `gotiq init` reminder when `.gotiq/` is not ignored by the project's
  `.gitignore`.

### 0.3 Local range and proof demo

- Ship a small intentionally vulnerable local range (IDOR, auth bypass, SSRF,
  business logic) with an exploit and a sealed check for each hole.
- End-to-end test: own loop starts from an authorised scope, proves a finding,
  writes the report, applies or records a fix, and passes a property retest.
- Export findings as JSON and SARIF 2.1.0 in addition to Markdown.
- Record real test evidence from this range in the repo.

### 0.4 Extensible tools and evaluation

- Plugin API for host-provided tools with the same scope, approval and logging
  rules as `http_request`.
- Optional sandboxed execution adapter (for example a container) so commands can
  run with the same budget and approval checks.
- Evaluation harness: local lab plus public vulnerable apps or CTF-style
  targets, scoring proof rate, false-report rate, retest correctness and time to
  close. Publish the task set, model settings and raw runs.
- Independent model reviews of the harness design and code before a 1.0 tag.

### Research questions

- Does guided mode help a learner pass gates with fewer hints than a bare chat?
- Does property-based retest catch weak patches that a payload-only retest
  marks as fixed? The local range should include at least one weak patch.
- Which tool output bounds keep runs within context while preserving proof
  details?
- How often do host agents skip calling `gotiq_approve` unless the MCP tool
  error makes the requirement explicit?

## Success measures

For the local range and any published evaluation:

- Every reported finding has a reproducible proof and linked evidence.
- No false report passes the gates.
- A weak patch that blocks only the original payload is classified as
  `partially_reproduced` or `reproduced`, never `not_reproduced`.
- A full engineer-track case completes through CLI, MCP and own loop.
- CI stays green on Python 3.11, 3.12 and 3.13 with lint, format, types, tests
  and a wheel smoke test.
