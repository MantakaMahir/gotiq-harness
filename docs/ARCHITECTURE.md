# Architecture

Gotiq has one job: keep a security case honest while any agent works on it. The
case, the method and the rules live in one place. Host agents, the CLI and
Gotiq's own loop all go through the same service.

```
Claude Code / OpenCode / Codex ──MCP──┐
gotiq CLI ────────────────────────────┼──> gotiq.service.Harness
gotiq run (own loop + provider) ──tools┘         |
                                                 ├── playbook.json (8 stages)
                                                 ├── gates.py (pass or block)
                                                 └── store.py (.gotiq/)
```

## Modules

| Module | Job |
|---|---|
| `store.py` | Reads and writes `.gotiq/`: config, cases, HTTP traffic log, runs. Atomic private writes, edit lock, symlink checks, corrupt-case skipping and reserved fields. |
| `playbook.py` + `data/playbook.json` | The 8 stages, checklists, coaching and gate ids. Data, not code. |
| `gates.py` | One pure checker function per gate id. Decides pass, blocker or warning from the case alone. |
| `coach.py` | Plain-text status, next-step checklist and stage explanations for guided and pro modes. |
| `report.py` | Renders the case as a Markdown report. Draft banner and redaction withholding before the report gate passes. |
| `service.py` | The `Harness` facade used by every front end: read, edit, advance, close, export, approvals. Case pinning and approval fingerprints. |
| `secretscan.py` | Shared secret-pattern checks for evidence, reports and file tools. |
| `cli.py` | The `gotiq` command line. |
| `mcp_server.py` | MCP server for Claude Code, OpenCode, Codex and other MCP clients. |
| `install.py` | Writes the skill file and project-scoped MCP config for each host. |
| `tools.py` | The own-loop tool belt and its safety policies: file reads, search, HTTP requests, harness edits. |
| `providers.py` | Anthropic Messages and OpenAI Chat Completions adapters over urllib. |
| `loop.py` | Gotiq's own agent loop, run recorder and transcript layout. |
| `bounding.py` | Head-and-tail bounding for oversized tool output. |

The core package uses only the Python standard library. The `mcp` extra adds the
MCP server dependency.

## Store layout

Everything for a project sits under `.gotiq/`:

```
.gotiq/
  config.json                 active case, last track and mode
  cases/<case-id>.json        one complete case record
  evidence/http.jsonl         requests made by the own-loop HTTP tool
  runs/<run-id>/
    events.jsonl              append-only turn, tool-call and tool-result log
    run.json                  final summary and usage
    tool-output/*.txt         full text for truncated tool results
```

Case files and exported reports are written atomically with a unique temp name,
run events are appended privately, and on POSIX files are created with mode
`0600` and `.gotiq/` folders with `0700`. Text is cleaned of lone surrogates
before JSON is written. `.gotiq/` is in this repo's `.gitignore`; customer
projects should ignore it too because cases hold private findings.

Every case mutation takes an edit lock: a process-wide `RLock` plus a file lock
on `.gotiq/.lock` (`msvcrt` on Windows, `fcntl` on POSIX). Two tools, threads or
processes adding evidence at the same time cannot overwrite each other. State
paths are checked for symlinks and junctions before reads and writes. Case
files that are not valid JSON objects are skipped and listed with
`Store.broken_case_files()` instead of breaking `cases` or `new`.

`Store.set_path` and `Store.add_item` refuse reserved fields (`id`, `stage`,
`status`, `approvals`, `skipped`, `usage`, `audit`, and a few more). Hypotheses
are only changed through `add_hypothesis`, `prove_hypothesis` and `resolve`.
Evidence is added with `add_evidence`; the only field-level edit is
`evidence.<id>.redacted` with a strict true or false. Approvals can only be
added through `Harness.approve`, which requires `approved_by` and records a
fingerprint of the hypothesis fields it covers.

The JSON store is not a trust boundary for a hostile `.gotiq/` folder cloned
from somewhere else. A case can contain arbitrary text that reaches a model
through the brief or tool output. Read scope, rules and approvals before
running a cloned case, the same way you would review a project script.

## Gates are code, not advice

Every stage names its gates in `playbook.json`. `gates.py` implements each id as
a function of the case. `evaluate_stage` raises if the playbook names a gate
with no checker, so the playbook and the code cannot drift apart silently.

The gate result is what blocks `advance`. The skill prompt tells the model the
same rules, but the rules do not depend on the model following them:

- **Own loop:** `tools.py` removes `scope` and `approvals` from the agent's
  reach and has no approve tool. `Harness` also blocks reserved fields, so even
  a generic `gotiq_set` cannot write them.
- **MCP:** tools wrap the same `Harness` calls. A `HarnessError` becomes an MCP
  `ToolError`, so the model sees `is_error=True` with the exact blockers or
  hint. It never sees a generic crash.
- **CLI:** the same checks apply to a person at a terminal.

Approvals are a human decision. `approved_by` is required everywhere, the MCP
instructions tell the agent to ask first, and the own loop cannot record one.
An approval for `H-1` stores a SHA-256 fingerprint of `id`, `title`,
`bug_class`, `target`, `why`, `impact`, `test_plan` and `risk`. If any of those
fields change, the approval no longer counts and must be asked again. `fix`
and `http-write` approvals have no hypothesis to bind.

`advance` re-checks every earlier stage gate before moving on, so a later edit
cannot leave a case past a failed gate. The report gates scan text and cited
evidence for secret patterns and require cited evidence to belong to the
reported hypothesis. A retest must cite at least one piece of evidence that is
not only the original report evidence. An engineer case reaches `closed` only
when the retest outcome is `not_reproduced` (or retest was skipped with a
reason); otherwise close it honestly with a reason.

Reports rendered before the report gate passes carry a DRAFT banner, withhold
unredacted evidence summaries and references, list only the reported
hypothesis and leave out retro notes.

## Own loop

`run_loop` starts from the active case, pins that case id for the whole run
(even if another tool switches the active case), builds the tool belt and asks
the provider for a turn. The first user message includes the scope, rules,
budget and open or proven hypotheses, so the model sees the rules from turn one.
A turn with no tool calls ends the run. A turn with tool calls executes them in
order, appends tool results and asks for the next turn.

Fixed bounds:

- `max_turns` (default 20) limits model turns.
- `MAX_TOOLS_PER_TURN` (default 8) executes only the first calls queued in one
  response. Extra calls get an error result and the model reconsiders.
- If a response stops because of the output limit (`max_tokens` or `length`),
  none of its tool calls execute. Each gets an error result and the model must
  re-issue complete JSON.
- Tool output is bounded to 200 lines and 24 KB (head and tail with exact
  dropped counts). When truncated, the full text is saved under the run folder
  and its path is added to the notice.
- Provider calls retry HTTP 408, 409, 425, 429, 500, 502, 503, 504, 529 and
  connection errors up to 3 attempts with exponential backoff. Auth, bad-request
  and other 4xx errors are not retried. `Retry-After` is honoured up to 5
  seconds.

Reliability details:

- **Malformed tool arguments** (truncated or non-object JSON from an
  OpenAI-compatible model) are marked with `parse_error`. The loop does not
  execute the call. It returns a message telling the model to re-issue the call
  with complete JSON. The assistant message kept in provider history rewrites
  bad arguments to `{"malformed_arguments": "<raw>"}` so strict servers accept
  the next request. Missing tool-call ids get a generated id that both the
  assistant message and tool results use.
- **Tool errors** (unknown tool, bad arguments, harness rejection, unexpected
  exception) become `ERROR: ...` tool results with `is_error=True`. They do not
  crash the run.
- **Provider failure or interrupt** still records `run.json` with status
  `error` or `interrupted` before the exception is re-raised.

## Tool boundaries

`read_file` resolves paths inside the project root, rejects `:` in paths,
blocks symlinks and junctions, blocks binary files, skips build folders and
refuses secret-like names (`.env`, `.envrc`, `.git-credentials`, `.pgpass`,
`.dockercfg`, `.aws`, `.kube`, `.ssh`, `terraform.tfstate`, `.tfvars`,
service-account files, keys, credentials) except safe examples such as
`.env.example`. It also refuses files whose text matches a known secret pattern.
It pages by `start_line` and `max_lines`. The one `.gotiq/` path it may read is
a saved own-loop spill file under `.gotiq/runs/<run-id>/tool-output/*.txt`, so
the model can read output that was too large for its history. Case files,
approvals and traffic logs stay blocked.

`search_files` walks the project without following symlinks or junctions, skips
the same hidden/build folders, secret-like files and files that match secret
patterns, and stops at 60 matches.

`http_request` validates the case and URL before any network call:

- `scope.authorization` and `scope.rules` gates must pass first;
- only `http` and `https`, no credentials, no fragments, no backslashes,
  whitespace or control characters, ASCII host names;
- scope entries and request URLs are compared on scheme, host and effective port
  (default ports normalized); an HTTP URL that matches `scope.allow` still
  fails when it matches a deny rule. Deny rules can be a full URL, a path-only
  prefix such as `/api/admin`, a host with optional path (`app.example.test/admin`)
  or a wildcard subdomain (`*.example.test/internal`). Other text is kept for
  people;
- path scope checks run on the percent-decoded, dot-normalized path. Raw
  percent-encoded dot, slash, backslash or percent signs and dot segments
  (`.` / `..`, including `.;` / `..;` forms) are rejected, so `/api/../admin`,
  `/api/%2e%2e/admin`, `/api/%2fadmin` and double-encoded variants do not pass
  an `/api` scope. The URL sent is the URL checked;
- headers are checked for CR/LF, control characters and size. Duplicate names
  (case-insensitive), `Host`, `Content-Length`, `Transfer-Encoding`,
  `Connection`, `Upgrade`, `TE`, `Trailer`, `Expect` and `proxy-*` are refused;
  values must be strings;
- a method-override header (`X-HTTP-Method-Override`, `X-Method-Override`,
  `X-HTTP-Method`) or a read-only method with a non-empty body needs the same
  `http-write` approval as a state-changing method;
- an optional `hypothesis_id` must exist, and an `active` or `write` hypothesis
  needs a current approval before the call;
- the request counter and optional time budget are enforced under the edit lock
  before the call;
- redirects are not followed; the `Location` header is reported as text;
- a simple `User-Agent` is added, and request and response (including failed or
  timed-out attempts) are appended to `.gotiq/evidence/http.jsonl`. If the log
  write fails, the tool says so instead of claiming it was logged.

Every HTTP response is labelled untrusted data in the tool result and prompt.

## Host install

`install.py` supports Claude Code, OpenCode and Codex. For each host it writes
the skill file from package data and merges a `gotiq` entry into the host's
project config:

- Claude Code: `.mcp.json` `mcpServers.gotiq`
- OpenCode: `opencode.json` `mcp.servers.gotiq` (`type: "local"`, command array)
- Codex: `.codex/config.toml` `[mcp_servers.gotiq]` (project scope, trusted
  projects only)

Existing entries are kept. For Claude Code and OpenCode, extra keys already on
the `gotiq` entry (for example `env`) are kept while `command` and `args` are
updated. Invalid JSON or TOML is refused and left untouched. An existing Codex
`gotiq` table is replaced so a moved project updates its path, and the new TOML
is parsed with `tomllib` before writing. Files are written with a temp file and
replace. Symlinked or junctioned folders and files inside the project are
refused. If an `opencode.jsonc` exists without an `opencode.json`, Gotiq prints
the snippet instead of editing a comment-bearing file.

The MCP command uses `GOTIQ_BIN` if set, otherwise
`sys.executable -P -m gotiq` from the environment that ran `install`. That keeps
the host config tied to the same install, avoids picking up a stale `gotiq`
binary from `PATH`, and stops a hostile project folder from shadowing the
`gotiq` or `mcp` modules.

## Influences

Gotiq is original code, built with lessons from public agent projects:

- **Strix** (`usestrix/strix`): bounding oversized tool results with head and
  tail plus a saved path, marking and repairing malformed OpenAI tool-call
  arguments, limiting tool calls per model turn, run folders with summaries,
  private file permissions.
- **SWE-agent** (`SWE-agent/SWE-agent`): the agent-computer interface idea,
  trajectory records for every run, hooks/events around the loop, bounded
  requery after format errors.
- **MCP Python SDK**: tool annotations and `ToolError` as the way to return a
  deliberate `is_error=True` result with a useful message.

Nothing here is copied from those repositories. Their designs were read for
patterns, then rewritten for a stdlib-only harness with a much smaller surface.

## Known limits

- No sandbox. The own loop has no shell, but `http_request` sends real traffic
  to targets the user put in scope.
- No automatic context compaction in the own loop yet. Tool output is bounded
  per call and turns are capped.
- Runs are recorded but cannot be resumed mid-run.
- MCP `gotiq_approve` cannot verify that a person really approved; it relies on
  the host agent asking the user, and records the name given. An MCP agent can
  call the tool itself.
- A cloned `.gotiq/` case is untrusted input. Symlink checks and corrupt-file
  skipping limit accidents, not a crafted case file.
- `scope.deny` free-text entries that are not a URL, path, host or wildcard host
  are recorded for people and not enforced by `http_request`.
- No hosted service, telemetry or scanner engines.
