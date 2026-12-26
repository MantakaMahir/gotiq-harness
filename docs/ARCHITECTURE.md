# Architecture

Kaiken has one job: keep a security case honest while any agent works on it. The
case, the method and the rules live in one place. Host agents, the CLI, the
autonomous scan command and Kaiken's own loop all go through the same service.

```
Claude Code / OpenCode / Codex / Cursor ──MCP──┐
Gemini CLI / Copilot / other MCP clients ──────┤
kaiken CLI ─────────────────────────────────────┼──> kaiken.service.Harness
kaiken scan ──> scan.py (fresh case + scope) ───┤          |
kaiken run ──> loop.py ──tools──┐               │          ├── playbook.json (8 stages)
                 │             ├─sandbox.py ────┤          ├── gates.py (pass or block)
                 │             ├─browser.py ────┤          └── store.py (.kaiken/)
                 │             └─agents.py ─────┘
                 └── providers.py (Anthropic, OpenAI-compatible, OpenRouter, Ollama)
```

## Modules

| Module | Job |
|---|---|
| `store.py` | Reads and writes `.kaiken/`: config, cases, HTTP traffic log, runs, child logs, run artifacts. Atomic private writes, edit lock, symlink checks, corrupt-case skipping and reserved fields. |
| `playbook.py` + `data/playbook.json` | The 8 stages, checklists, coaching and gate ids. Data, not code. |
| `gates.py` | One read-only checker function per gate id. Decides pass, blocker or warning from the case. A few checkers also read the recorded traffic log. They never change anything. |
| `coach.py` | Plain-text status, next-step checklist, stage explanations and the shared `case_brief` used by the loop and subagents. |
| `report.py` | Renders the Markdown, self-contained print-ready HTML, findings JSON, CSV, SARIF 2.1.0 and coverage exports. Escapes target-derived text, validates CWE and CVSS v3.1 metadata and computes CVSS scores, builds the clear client header and the honest proof-strength and limits block, and marks drafts before the report gate passes. |
| `chains.py` | Fixed power list, fixed power-to-power edge table and shortest-path search over proven findings only. Unproven links grant nothing. A failed chain step closes its power until new evidence reopens it, but never a power another finding has proven. A finding that needs several others joins their chains. Feeds `kaiken next` and the report chains section. |
| `fingerprint.py` | Deterministic finding fingerprints from normalized class, host, route and parameter with explicit gaps, proof hashes, proof-quality comparison for duplicate upgrades, sibling-route hints and known-issue matching. |
| `coverage.py` | Coverage report over the case: API surface counts, route facts and applicable bug classes, harness-saw versus agent-says route matrix by user, least-tested hints, hypotheses, known versus new findings, evidence, report coverage notes and completeness. |
| `created.py` | Objects the test created: reads the new object's own URL from a created reply and decides whether a write goes to that exact object (same origin, path and query). Pure helpers. |
| `service.py` | The `Harness` facade used by every front end: read, edit, advance, close, export, approvals, surface ledger. Case pinning and approval fingerprints. |
| `secretscan.py` | Shared secret-pattern checks for evidence, reports and file tools. |
| `redact.py` | Shared masking of secret headers, echoed secrets in bodies and saved tool arguments. Also covers encoded forms and the passwords of named users. |
| `filesafety.py` | Shared file rules: refuses secret files, skipped folders and symlinks for the file tools, source scans and code evidence. |
| `untrusted.py` | Wraps text from the target in markers with a random id, so it cannot pose as Kaiken instructions. |
| `errors.py` | `HarnessError`, the error type that people and agents can act on. |
| `cli.py` | The `kaiken` command line: case commands, `run`, `scan`, `setup`, `doctor`, `runs`, `sandbox`, `skills`, `install`, `export`, `surface`, `proof`, `retest`, `verify`, `source`, `import-har`, `known`, `mcp`. |
| `mcp_server.py` | MCP server with 54 tools for host agents. |
| `install.py` | Writes the skill file and project-scoped MCP config for supported hosts. |
| `setup.py` | One-command non-interactive setup: create the first case if none exists and connect detected hosts, reusing the installer. Idempotent and non-destructive. |
| `doctor.py` | Read-only offline health check: Python, case, provider env, MCP extra, Docker, browser, host configs and git hygiene. Also holds the pre-scan target answer check. Returns pass, warn or fail with fix hints. |
| `tools.py` | The own-loop tool belt and its safety policies: file reads, search, HTTP requests, traffic history, replay and diff, HAR import, proof scripts, retest, OOB listener tools, surface ledger tools, harness edits, sandbox, browser, skills, subagents. |
| `traffic.py` | One unified traffic log format for `via=http`, `browser`, `shell` and `har`, shared `REQ-n` id allocation, browser and shell recorders, HAR parsing with size and entry caps, masking and scope annotation. |
| `proof.py` | Proof scripts stored under `.kaiken/proofs`, run twice with a fresh random marker, engine proof evidence creation, and harness-run script or recorded-request retests with run records. |
| `checkers.py` | Code-decided vulnerability checkers for SQL injection, template injection, path traversal, timing, open redirect, path-shape bypass and callbacks. Each sends normal, harness-random attack and near-identical control requests for repeated rounds through the HTTP safety path and records engine proof. |
| `canaries.py` | Hash-only planted secret canary store (`.kaiken/canaries.json`), bounded scanning, constant-time hash compare, redaction of every tool result and state write, cleanup of older files, and engine proof tied to the request id when the target returned a value the tester had not sent. |
| `ai_check.py` | Real AI feature and MCP probes: planted canary return, OOB callback, tool-side nonce callback and JSON-RPC `tools/list` against an unknown-method control, with normal, attack and control rounds and engine proof. |
| `auth.py` | Named users: checks `scope.identities`, runs the login recipe through the normal HTTP path, makes TOTP codes and keeps sessions private. |
| `authmatrix.py` | Sends one recorded request as every named user and shows a short table of leads. It checks the whole plan against scope, approvals and budget first. |
| `checks.py` | Passive checks over the recorded traffic. They send nothing and spend no budget, and every result is a lead, not proof. |
| `crawler.py` | Small same-site crawler for HTML pages. The caller sends the requests, so scope, budget and logging stay in one place. |
| `sourcecode.py` | Reads project files without running them. Finds FastAPI, Express and Next.js routes for the surface ledger, and risky calls as leads. |
| `toolbox.py` | List of the ten security tools in the sandbox: what each one is for, how to call it, and a short summary of its output. |
| `surface.py` | OpenAPI/Swagger, robots.txt and sitemap parsing, read-only endpoint extraction, exact/template matching, automatic skip rules and the surface summary. |
| `jsroutes.py` | Finds routes, API paths, API hosts, chunks and source maps in page HTML and JavaScript text. Pure, no network, no JavaScript engine. |
| `trafficdiff.py` | Compares two recorded exchanges and reports credential class, request match, body/status change and changed JSON fields. |
| `oob.py` | Loopback-first out-of-band callback listener with per-URL tokens, header redaction and callback caps. |
| `providers.py` | Anthropic Messages and OpenAI Chat Completions adapters over urllib, provider aliases, retries, `fork()`, model fallback with rest periods and per-call usage tracking. |
| `costs.py` | Money cap from the editable price file, per-call cost counting from usage (helpers stop at 90 percent of the cap) and model-per-role settings. Unknown-priced models are reported as unknown and refused when a cap is set. |
| `roe.py` | Rules of engagement: test-hour windows with fixed UTC offsets, a shared per-minute request limiter and forbidden technique classes or words. One check used by HTTP, shell/Python, browser and shell relay paths. |
| `marker.py` | Optional client-name header (`scope.marker`, off by default): validates the header name and attaches a random per-project token from `.kaiken/config.json` to HTTP, browser and sandbox paths. Never a fixed install id and never a secret. |
| `loop.py` | Kaiken's own agent loop, run recorder, manager lifecycle, transcript layout, request pacing, context compaction and run metrics. |
| `context.py` | Char-based context compaction for the own loop: estimates history size from its JSON length, shortens old tool results first so turns stay, drops the oldest turn groups only when needed, and notes that earlier results were shortened. Pure, no mutation. |
| `resume.py` | Resume a recorded run: resolve the run id (or `last`), check it belongs to this project and is not closed, and build a bounded text brief from the recorded state. Never switches the active case. |
| `pacing.py` | `RequestPacer`: a shared adaptive minimum-interval limiter for outgoing HTTP requests. It honours `Retry-After` on 429, halves the rate, recovers slowly after successful answers and stops further requests for 30 minutes after two refused credentialed logins on a login-like path. Interval 0 never sleeps until the server asks. |
| `scope.py` | URL and endpoint matching against `scope.allow` and `scope.deny`, and `ScopePolicy`, the live view used by the sandbox and browser. |
| `egress.py` | Scope-checked network paths: the trusted end of the sandbox relay and the browser's loopback proxy. |
| `_relay.py` | The relay protocol. Stdlib only and standalone, because its source also runs inside the container. |
| `sandbox.py` | Docker sandbox: image build, container lifecycle, scoped network, shell and Python execution. |
| `browser.py` | Lazy Playwright Chromium session on its own thread, with route, redirect and proxy scope checks. |
| `skills.py` | Loads the built-in security knowledge packs and builds the skill index. |
| `agents.py` | Read-only subagent pool with threads, timeouts, limits, per-helper browser sessions, stop and message control, honest closing sections and per-child transcripts. |
| `scan.py` | Autonomous scan planning, target normalization, fresh case setup, task text and finding thresholds. |
| `range.py` | Intentionally vulnerable local HTTP range (loopback only) with five known holes in vulnerable, fixed and weak modes. Offline target for end-to-end tests. |
| `bounding.py` | Head-and-tail bounding for oversized tool output. |
| `eval.py` | Scoring for the evaluation harness: loads the expected findings of a target, matches a scan against them and adds up many runs. |

The core package uses only the Python standard library. The `mcp` extra adds the
MCP server dependency and the `browser` extra adds Playwright. Both are optional;
neither is imported at package import time.

## Store layout

Everything for a project sits under `.kaiken/`:

```
.kaiken/
  config.json                 active case, last track and mode
  cases/<case-id>.json        one complete case record
  evidence/http.jsonl         unified traffic log: via http, browser, shell or har, with REQ-n ids
  proofs/<case-id>-P-n.py     saved proof scripts, metadata only in the case
  known_issues.json           target-scoped known issues loaded into new cases
  runs/<run-id>/
    events.jsonl              append-only turn, tool-call and tool-result log
    run.json                  status "running" at start, then final summary and usage
    tool-output/*.txt         full text for truncated tool results
    agents/agent-<n>.jsonl    subagent turns, tool results and finish state
    browser/shot-<nnn>.png    browser screenshots
    artifacts/*               scan report.md, findings.json, findings.sarif and coverage.json
```

Case files and exported reports are written atomically with a unique temp name,
run events are appended privately, and on POSIX files are created with mode
`0600` and `.kaiken/` folders with `0700`. Text is cleaned of lone surrogates
before JSON is written. `.kaiken/` is in this repo's `.gitignore`; customer
projects should ignore it too because cases hold private findings.

Every case mutation takes an edit lock: a process-wide `RLock` plus a file lock
on `.kaiken/.lock` (`msvcrt` on Windows, `fcntl` on POSIX). Two tools, threads or
processes adding evidence at the same time cannot overwrite each other. State
paths are checked for symlinks and junctions before reads and writes. Case
files that are not valid JSON objects are skipped and listed with
`Store.broken_case_files()` instead of breaking `cases` or `new`.

`Store.set_path` and `Store.add_item` refuse reserved fields (`id`, `stage`,
`status`, `approvals`, `skipped`, `usage`, `audit`, and a few more). Hypotheses
are only changed through `add_hypothesis`, `prove_hypothesis` and `resolve`.
Evidence is added with `add_evidence`; the only field-level edit is
`evidence.<id>.redacted` with a strict true or false. Approvals can only be
added through `Harness.approve`, which requires `approved_by`. Per-hypothesis
approvals record a fingerprint of the hypothesis fields they cover.

The JSON store is not a trust boundary for a hostile `.kaiken/` folder cloned
from somewhere else. A case can contain arbitrary text that reaches a model
through the brief or tool output. Read scope, rules and approvals before
running a cloned case, the same way you would review a project script.

## Gates are code, not advice

Every stage names its gates in `playbook.json`. `gates.py` implements each id as
a function of the case. A few of them also read the recorded traffic log.
`evaluate_stage` raises if the playbook names a gate
with no checker, so the playbook and the code cannot drift apart silently.

The gate result is what blocks `advance`. The skill prompt tells the model the
same rules, but the rules do not depend on the model following them:

- **Own loop:** `tools.py` removes `scope` and `approvals` from the agent's
  reach and has no approve tool. `Harness` also blocks reserved fields, so even
  a generic `kaiken_set` cannot write them. Subagents get an even smaller
  read-only tool belt.
- **MCP:** tools wrap the same `Harness` calls. A `HarnessError` becomes an MCP
  `ToolError`, so the model sees `is_error=True` with the exact blockers or
  hint. It never sees a generic crash. Each MCP session pins one case after the
  first request or scope-stage exit, refuses scope edits except adding deny rules
  or rules, copies the current scope into a new case, and refuses `kaiken_use_case`
  when the target case has a wider allow scope, looser deny rules or rules, a
  higher or missing budget cap, or a write grant or an `active-tests` grant the
  session does not already hold. A case made by `kaiken_new_case` starts with its
  copied scope locked, a session pinned to a case past the scope stage starts
  locked, and the lock is stored on the case (`scope_locked`) so a restart does
  not reopen it. A first case from `kaiken_init` can still set its scope.
- **CLI:** the same checks apply to a person at a terminal. After the scope
  stage, changing `scope.allow`, `scope.budget`, `scope.authorization`,
  `scope.roe` or `scope.marker`, or removing a deny rule, needs an interactive
  terminal and a typed `CONFIRM`.

Approvals are a human decision. `approved_by` is required everywhere, and the own
loop cannot record one. MCP `kaiken_approve` returns the command a person must
run. The CLI command needs an interactive terminal and a typed confirmation. It
hashes the text it showed (hypothesis fields, scope, rules), and
`Harness.approve` refuses when that hash no longer matches, so an agent cannot
swap the test while the person reads. Case text is printed without control
characters, so it cannot hide or fake the prompt. `method` records how each
approval was given.
An approval for `H-1` stores a SHA-256 fingerprint of `id`, `title`,
`bug_class`, `target`, `why`, `impact`, `test_plan` and `risk`. If any of those
fields change, the approval no longer counts and must be asked again. `fix`,
`http-write` and the other scope-wide approvals have no hypothesis to bind.

`kaiken scan` can record scope-wide grants from the command line: `active-tests`
for `--allow-active`, `write-tests` plus `http-write` for `--allow-write`, and
`shell-network` for `--allow-shell-network`. `is_approved` accepts `active-tests` or `write-tests` for an
`active` hypothesis and only `write-tests` for a `write` hypothesis. These
grants have no hypothesis fingerprint because the person who authorised the
scan granted the risk class for the whole case. The own loop cannot add them. They
come from the scan flags, from `kaiken approve`, or from
`kaiken mcp --lab-approvals` in a local lab.

`advance` re-checks every earlier stage gate before moving on, so a later edit
cannot leave a case past a failed gate. `report_recorded` requires every gate
through the report stage to pass (skipped optional stages are honoured; warnings
do not block), not only the report fields. Evidence is either recorded (the
harness matched a `request_id` in this case's traffic log and attached a
redacted exchange snapshot) or typed (`recorded: false`, labelled `agent
statement, not verified by Kaiken` in every export). The report gates scan the
text and evidence of every proven finding for secret patterns, require cited
evidence to belong to the reported hypothesis, and require every proven finding
to have steps, fix and verification. `prove.evidence` refuses evidence linked to
another hypothesis and requires high or critical findings to cite a recorded
`attack` request and a recorded `control` request from distinct request IDs;
both must have a recorded answer, fit the finding target (including `{param}`
templates), differ as requests (comparing method, URL, body and headers,
including the keyed hash stored for redacted identity headers), and have
different answers (status, body or `Location`). Changed-data findings must also
cite named-account 2xx reads of the affected record before and after the write
with a visible change and no other write between them; without that clean proof
the finding stays `unconfirmed` and cannot be high or critical. Body masking
keeps identity proof values such as booleans, numbers, short role names and
test-user names, matches field names as whole words, and covers full
private-key blocks, XML elements, HTML inputs and JSON inside JSON strings;
secret fields always mask. Reports and exports label recorded evidence
`recorded by Kaiken, conclusion by the agent` unless code decided the result.
Evidence added after the report stage (for example during a retest) is exempt
from the report's evidence completeness check. `report.surface` requires every
read-only endpoint in the API surface ledger to be tested or skipped with a
reason; reached-but-not-tested endpoints still block, while endpoints dropped by
the cap produce a warning naming the count. `report.severity` warns when a
`high` or `critical` finding has no `severity_reason`, and compares the report
rating with the hypothesis rating. A retest must cite fresh evidence recorded in
the retest stage or later. A harness retest run stores `retest.run` with its
outcome, booleans, variants, control, normal request and evidence ids. Gates
derive outcome, booleans and evidence from that run record, reject claims that
contradict it, and reject `unclear` (a crash, non-zero exit, missing traffic,
route mismatch or failed normal request) because an unclear run is not a fix.
The run must be for the finding in the report. Reports and exports say `fixed`
only for such a run; a typed answer is shown as stated by the tester.
Retest outcomes include `partly_reproduced` (old proof failed, the security
property still fails) alongside `reproduced` and `not_reproduced`. Old cases
with typed booleans and no run record still pass the gate. An engineer case
reaches `closed` only when the retest outcome is `not_reproduced` (or retest
was skipped with a reason, or marked `not_run` with a reason and no boolean
answers); otherwise close it honestly with a reason. Blank map list items are rejected. Targets are checked
when set: `METHOD /path`, `METHOD /path on http://host:port`, URLs, bare paths
and source files are accepted; two routes in one target are refused with
guidance. `record_finding` accepts an existing `hypothesis_id` with lead fields
and updates that finding. Recorded surface fills empty or guessed map assets and
entry points; map and pick warn when no request is recorded yet; the report
warns when most of the budget is left and lists skipped or refused items with
one next idea each.

Reports rendered before the report gate passes are drafts: they carry a
prominent DRAFT banner, withhold unredacted evidence summaries and references,
and list every proven finding worst first (the reported hypothesis and every
additional proven finding), never only the reported hypothesis. Every proven
finding has its own effective severity (the higher of its own rating and the
report rating for the reported hypothesis) and reason; the report header is
rated by the worst finding and `findings()` orders the data the same way for
JSON, CSV and SARIF. The Markdown, HTML and JSON header shows the target URL or
name, created and updated dates, authorisation text, who authorised it
(`scope.authorized_by`, shown as `Authorised by`), Kaiken version and a plain
state (`draft`, `complete`, `closed` or `fixed and verified`, the last only when
every proven finding is fixed); raw stage and status wording is secondary and
shown for drafts only.

Markdown and HTML escape target-derived text in titles, summaries, steps,
coverage notes and evidence snippets so target text cannot change the page.
Preserved secret placeholders are escaped so they cannot become Markdown links,
block text cannot start a setext heading or code fence, and C0 control and bidi
characters are removed. Secret masking runs before escaping and is preserved in
every format. Every
Markdown and HTML report includes a `Proof strength and limits` block: it states
each finding's proof strength (`recorded by Kaiken, conclusion by code`,
`recorded by Kaiken, conclusion by the agent`, or `agent statement, not verified
by Kaiken`) and whether recorded attack and control requests are linked for
traffic comparison, then lists what was not tested from coverage notes and the
API surface ledger, including skipped and reached-but-not-tested endpoints. JSON
exports carry `proof_strength`, `not_tested`, `created_at`, `updated_at` and
`state`. The HTML export is one self-contained document with A4 print CSS, no
remote assets or scripts, and the same header, findings, evidence, honest block
and coverage limits as Markdown.

Optional `cwe`, `cvss`, `file` and `line` fields live on the report object or a
hypothesis. `service.py` validates them on edit and `gates.py` rejects malformed
values at the report gate without changing existing gates. CWE ids must match
`CWE-<positive number>` and are never invented; CVSS must be a complete CVSS
v3.1 base vector parsed in code, with score and rating computed by Kaiken and
agent-supplied score or rating fields refused; a line needs a real file. On edit
and at the report gate (when the project root is known) Kaiken verifies that the
file exists in the project and the line is inside it, and findings never pair a
file from one record with a line from another. SARIF
2.1.0 uses fixed rule ids based on CWE (`CWE-79`) or a deterministic sanitized
`kaiken-` bug-class id, with `shortDescription`, `fullDescription`, `helpUri`,
`help`, `properties.tags`, and `properties.security-severity` from the computed
CVSS score when known. Results carry `partialFingerprints`. A result includes
`physicalLocation` with `artifactLocation.uri` and `region.startLine` only when
a real `file` and `line` are recorded; otherwise it uses `logicalLocations` and
sets `has_physical_location` false. GitHub code scanning requires a physical
location, so this SARIF is not for GitHub ingestion without one, as the run
properties and rule help state.

All formats carry the tool version, schema version, generated timestamp, target
and `draft` flag; fixed findings export as `fixed` and SARIF marks them
`baselineState: absent` with a suppression. Secret matches are masked in every
export, unredacted evidence summaries are withheld, and CSV cells starting with
a formula character are prefixed with a quote. `kaiken export` accepts `md`,
`html`, `json`, `sarif`, `csv` and `coverage`, infers the format from `.md`,
`.html`, `.json`, `.sarif`, `.csv` or `.coverage`, and refuses unknown file
extensions with a clear message.

Findings JSON and SARIF carry a deterministic fingerprint built from the
normalized bug class, host, route and parameter. Missing parts are listed in
`fingerprint_gaps` instead of being guessed, and SARIF
`partialFingerprints["kaikenFinding/v1"]` matches the finding `fingerprint`.
Recording a proven finding with the same fingerprint as an existing proven
finding merges the stronger proof into the existing finding and drops the
duplicate instead of adding a second finding. The earlier evidence stays cited
on the finding, oldest first, and is listed in `carried_evidence_ids`: gates and
the second check judge only the evidence of the current proof. Each confirmed finding also adds a
`Check sibling routes` hint to prove output and `kaiken next`, naming tracked
routes that share a path segment.

The route coverage matrix maps fixed route facts (id parameters, URL or file
parameters, state-changing methods, GraphQL, reflected input and auth-required
hints from specs or 401/403 answers) to fixed bug classes. Ordinary use never
counts as a test: an id in the path, an echoed word, a normal write, a file name
or a plain GraphQL query credits no class. A route and class pair is
harness-tested only when the recorded traffic shows one of these:

- a request with a real payload for that class (for CSRF, a write that says it
  came from another site) and a valid 2xx answer. 401, 403, 500 and network
  errors do not count for a payload;
- for IDOR, the same request sent as two users, where one got a 2xx answer. A
  clean refusal of the other user counts. For auth bypass, a request without a
  login that got in on a route that needs one, or that was compared with a
  working one. The access matrix sends exactly these requests;
- a checker, callback or timing result with the verdict `confirmed` or
  `not_confirmed`, whatever the status, or a planted canary that came back.
  `unclear` does not count;
- a recorded attack request and a different recorded control request, both
  cited for a finding of that class, or a confirmed proof script.

Agent claims stay in `agent_says`, separate from `harness`. Imported HAR traffic
is not a harness test. The user dimension lists scope identities when present,
otherwise `operator` and `none`. Credit goes to the identity in the traffic log,
never to the `account` label on evidence; shell and browser requests have no
recorded user and show as `unnamed`. `missing_users` lists named users that have
not run a test yet. When `scope.identities` has users, `account` must be one of
them (or `operator`, `none`, `custom`) and cannot differ from the named user the
log recorded. The ledger keeps up to 25 requests per endpoint and drops plain
traffic first, so a real test is not pushed out. POST, PUT, PATCH and DELETE
traffic joins the surface ledger so write routes are covered too. Least-tested
pairs flow into `kaiken surface`, `kaiken next`, `kaiken export --format coverage`
and the MCP coverage tool.

Known issues live in `.kaiken/known_issues.json` with entries holding the
fingerprint, normalized parts, gaps, proof hash, title, bug class, target,
note and timestamp. `kaiken known list`, `kaiken known add --finding H-1` and
`kaiken known import --file path.json` manage the file. New cases load the
entries, and findings matching both the fingerprint and stored proof hash are
labelled known or expected in findings data, Markdown, HTML and SARIF and
counted separately from new findings. A different proof for the same
fingerprint is not suppressed. An import entry needs `proof_hash` or the
`proof` text; an entry without either is refused. Entries saved without a proof
hash by an older version stay in the list but never match a finding. Known issues remain proven findings; they are
only labelled.

## Own loop

`run_loop` starts from the active case, pins that case id for the whole run
(even if another tool switches the active case), creates lazy sandbox and
browser managers, creates the subagent pool when agents are allowed, builds the
tool belt and asks the provider for a turn. The first user message includes the
scope, rules, budget, open or proven hypotheses, the skill index and the sandbox
mode, so the model sees the rules from turn one. A turn with no tool calls ends
the run. A turn with tool calls executes them in order, appends tool results and
asks for the next turn. In `finally`, the pool, the OOB listener (when started),
the browser manager and the sandbox manager are closed, removing the container.

Root run options:

- `max_turns` (default 20 for `kaiken run`; set by scan mode for `kaiken scan`)
- `sandbox_enabled` (`--no-sandbox` turns it off)
- `workspace_write` (`--workspace-write` mounts the project read-write)
- `open_egress` (`--open-egress` gives the sandbox a normal network; needs the `shell-network` approval) and the `shell-network` approval that also gates scoped shell/Python traffic and counts each connection toward the request budget
- `browser_enabled` (default true; lazy, only starts on first browser action)
- `allow_agents`, `max_agents`, `agent_max_turns`
- `max_minutes` (time budget; the run stops with status `budget` and stop reason `time_budget`)
- `min_interval_ms` (`--min-interval-ms`; request pacing, 0 means no delay)
- `max_context_chars`, `keep_recent_turns` (context compaction; also `KAIKEN_MAX_CONTEXT_CHARS` and `KAIKEN_KEEP_RECENT_TURNS`)
- `max_cost` (`--max-cost`; the run stops with status `budget` and stop reason `cost_budget` before the next call once the spend has reached the cap, so the last call can go a little over it; helpers stop at 90 percent)
- `helper_model`, `fallback_models` (`--helper-model`, `--fallback-model`; also `.kaiken/models.json`)
- `resumed_from` (set by `kaiken run --resume`)

Fixed bounds:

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
  `error` or `interrupted` before the exception is re-raised. Run cleanup still
  runs.

Context compaction:

Before each provider call the adapter estimates the message-history size and
compacts it when it passes a character budget. The estimate is the length of the
history's JSON serialization, a cheap stand-in for token pressure, not an exact
token count. Compaction keeps the preamble (system prompt and first user
message), shortens the oldest tool results first so every turn can stay, and
only drops the oldest whole turn groups when shortening is not enough. A note on
the first user message says earlier tool results were shortened and the case
file is the source of truth; after each trim the adapter also injects a fresh
case brief and recent request id list. The budget defaults to 160,000 chars with
the newest 6 turns kept; override per run or through
`KAIKEN_MAX_CONTEXT_CHARS` and `KAIKEN_KEEP_RECENT_TURNS`. Each pass appends a
`context_compacted` event and `run.json` carries a `compaction` summary.

Cost and model settings:

The own loop counts cost per model call from the usage counts the provider
returns. Prices come from an optional user-edited file. The first readable one
wins: `KAIKEN_PRICES_FILE`, the project's `.kaiken/prices.json`, then the user
config (`~/.config/kaiken/prices.json`):

```json
{"models": {"model-name": {"input_per_million": 1.5, "output_per_million": 6.0}}}
```

A model missing from the file has no price: its cost is reported as unknown in
the run summary (`cost.cost_known` is false with the model names listed), and
when `--max-cost` is set the loop refuses before any model call instead of
guessing. With a cap, the root stops at the cap and helper roles (subagents)
stop at 90 percent so the root keeps room to finish the report. The run stops
with status `budget` and stop reason `cost_budget` before the next call. Model
per role and fallbacks come from an optional `.kaiken/models.json` (or
`~/.config/kaiken/models.json`, `KAIKEN_MODELS_FILE`):
`{"helper_model": "...", "fallbacks": ["..."], "rest_minutes": 5}`,
overridden by `--helper-model` and `--fallback-model`. The root model comes from
`--model` or `KAIKEN_MODEL`; a `root_model` key in the file is read by the loader
but does not override an explicitly chosen root model. When the active model
fails with a provider error it is rested for the configured minutes and the
next model in the chain is tried, keeping the conversation history for another
model of the same provider type.

Request pacing:

`run_loop` builds one `RequestPacer` from `min_interval_ms` and shares it with
the root loop and every subagent. `wait()` runs immediately before each
`http_request` and `http_replay` network call, outside the store edit lock, so
pacing never blocks case writes. Interval 0 never sleeps unless the server asks.
On HTTP 429 the pacer waits as long as `Retry-After` asks, halves its rate, then
recovers slowly after successful 2xx/3xx answers. After two refused credentialed
logins (401/403) on a login-like path it blocks a further 30 minutes to protect
the account. Browser asset requests do not go through the pacer or the HTTP
request budget.

Run metrics:

`run.json` records three metrics for later scoring: `duration_seconds` (from
`started_at` to `finished_at`), `findings_proven` (hypotheses with status
`proven` at run end) and `requests_used` (the case's `http_requests` count at run
end). `kaiken runs` prints the duration when present and still reads older
summaries that lack these fields.

## Resume

`kaiken run --resume RUN_ID|last` continues a recorded run. Resume continues from
recorded state, not hidden model memory. `resume.py` resolves the run (the newest
run folder by id for `last`, even when its summary is missing), checks the run
belongs to this project and its case is not closed, then builds a bounded text
brief from the run's `run.json`, its `events.jsonl` and the live case. A run
writes `run.json` with status `running` as soon as it starts, so a killed run can
be resumed. The brief holds the original task, the prior stage and status, the
last assistant message, recent tool calls, the live budget and gate status, and
instructions to continue the same case. The resumed run is a fresh loop over the
same pinned case and records `resumed_from` in `run.json`. Its model and provider
are chosen in order: command-line flags, then the environment (`KAIKEN_MODEL` and
`KAIKEN_PROVIDER`), then the prior run's recorded model and provider. The case
time budget is re-checked first, so a spent or invalid budget refuses before any
provider call. The prior interval is restored from `run.json`; recorded auth
header names must be supplied again with `--header-env` before the run resumes.
Values are never stored.

## Subagents

`AgentPool` holds at most 8 children per run. `spawn_agent` starts a daemon
thread and returns the public record without output; `wait_agent` joins with a
timeout up to 600 seconds and returns status and output; `list_agents` returns
the task list with id, name, task, status, turns and last result (plus final
output); `stop_agent` asks a running helper to stop cooperatively at its next
safe point; `message_agent` queues a root message for a running helper and
reports clearly when it already finished. A child runs its own provider from
`provider.fork()` against the same pinned case. Its tool options set
`readonly=True`, `agents=None` and `include_agent_tools=False`, leaving a
24-tool belt: harness read tools, file tools, HTTP tools (including body, batch,
history, replay, diff and WebSocket), `js_routes`, `crawl_site`,
`traffic_checks`, `surface_sweep`, the `oob_*` callback tools, browser,
`load_skill` and `kaiken_surface`. It has no shell or Python tool. It
cannot edit the case, approve, advance, close, change scope or approvals, or
spawn or control another child. Each child gets its own browser manager and
session from `BrowserManager.child()` with the same scope policy, artifacts
dir, enabled flag and case guard; closing the child closes its browser session
and leaves the root browser untouched. Each child also has its own callback
listener, stopped when the child ends.

Child limits: 12 turns by default, 4 tool calls per turn, output bounded to 150
lines and 16 KB, up to 5 skill packs loaded into its first message. Messages
from the root arrive on the child's next turn or before it finishes. Every
ending appends three honest closing sections when the helper did not include
them: what is false or not proven, what changed, and what is next. Child events
(`agent_started`, `agent_turn`, `agent_tool_result`, `agent_message_queued`,
`agent_message_delivered`, `agent_message_rejected`, `agent_stop_requested`,
`agent_finished`) append to `.kaiken/runs/<run-id>/agents/agent-<n>.jsonl`.
Child errors are captured as status `error` with the exception text; hitting
the turn cap is status `max_turns`; a root stop or run end is status `stopped`.
The run summary stores a snapshot of the children under `agents` when any
exist. `Provider.fork()` copies adapter settings and starts with empty
messages; the base `Provider` raises `ProviderError` so custom providers fail
cleanly inside the child thread.

## Sandbox

`SandboxManager` starts at most one `DockerSandbox` per run, lazily on first
use, and closes it at the end. `ensure_ready()` checks Docker and the image
without starting a container; `kaiken scan` checks target spelling, the provider
key and model, and that each HTTP target answers before it calls `ensure_ready`
or creates the case. The default image is `kaiken-sandbox:latest`, built from
`data/sandbox/Dockerfile` when missing. `KAIKEN_SANDBOX_IMAGE` overrides the
image name; a missing custom image is not built automatically.

`docker run` args: detached, `--rm`, unique name, `--init`, `--memory 2g`,
`--cpus 2`, `--pids-limit 512`, `--security-opt no-new-privileges`, bind mount
`<project>:/workspace:ro` (or `:rw` with `--workspace-write`), workdir
`/workspace`, image command `sleep infinity`. No host environment variables are
passed. The image runs as the non-root `pentester` user and includes ten toolbox
commands (`nmap`, `sqlmap`, `ffuf`, `nuclei`, `httpx`, `katana`, `gitleaks`,
`osv-scanner`, `opengrep` and `jq`) plus `subfinder`, `naabu`, `whatweb`,
`wafw00f`, `curl`, `git`, `ripgrep` and Python 3.

Commands run with `docker exec -i <container> timeout -s KILL <seconds> sh -c
<script>`. The script keeps a per-session working directory file
`/tmp/kaiken-cwd-<session>`, changes into it when present, runs the command,
saves `pwd` and exits with the command status. `python_exec` runs `python3 -`
with the script on stdin. Timeouts are 1 to 600 seconds. Exit codes 124 and 137
are reported as timed out. Output is capped in the middle at 200,000 chars.
Workdir must be relative to `/workspace`; absolute paths, drive letters and
`..` are rejected. Session names are limited to letters, digits, `_` and `-`.

## Browser

`BrowserManager` lazily starts one `BrowserSession` per run. `_ensure()` imports
`playwright.sync_api` through `importlib` only when the first action needs it;
if the extra or browser binary is missing it raises an install hint as a tool
error. Chromium launches headless. A context is created with a fixed viewport
and `context.route("**/*", handler)` before the first page. The route handler
continues `about:`, `data:` and `blob:` URLs and asks the case scope check about
everything else; any out-of-scope URL, check error or missing target aborts with
`blockedbyclient`. `goto` also checks scope before launching the browser.

Actions: `goto`, `snapshot`, `click`, `fill`, `press`, `wait`, `evaluate`,
`screenshot`, `back`, `forward`, `reload`, `scroll`. Page text and
interactive-element summaries are capped and labelled untrusted data.
Evaluation results are capped at 8,000 chars. Screenshots are written under
`.kaiken/runs/<run-id>/browser/shot-NNN.png`. Browser timeouts are 100 to 60,000
ms (wait up to 30,000 ms).

## Skill packs

Each pack is `data/skills/<slug>/SKILL.md` with YAML-style frontmatter (`name`,
`description`). `skills.py` lists valid directories, parses the description,
validates names against `^[a-z0-9][a-z0-9-]{0,63}$`, and returns the raw markdown
through `load_skill`. `skill_index()` is included in the first message of the
root loop, and scan and loop prompts tell the model to load only the matching
packs, not all of them. 56 packs ship in the wheel:
access-control-idor, ai-agent-security, api-security, api-surface-testing,
argument-and-parser-edge-cases, authentication-jwt, browser-security,
business-logic-race, cache-host-header-redirect, clickjacking,
cloud-and-secrets, cloud-providers, command-injection-rce, cors,
counterevidence-and-severity, csrf, desktop-apps, expert-methodology,
exploit-chaining, file-upload-path-traversal, fix-verification,
framework-deep-dives, graphql-and-websockets, grpc, header-injection,
http-request-smuggling, identity-platforms, information-disclosure,
kubernetes-and-containers, ldap-and-xpath, llm-and-ai-apps, mass-assignment,
mcp-servers, nosql-injection, oauth-sso-saml, observability-stacks, passkeys,
php-and-aspnet, planner-executor-discipline, prototype-pollution,
query-language-injection, recon-and-attack-surface, recon-tooling,
resource-exhaustion, saml, scan-strategies, session-mfa-ato,
source-audit-playbook, sql-injection, ssti-and-deserialization, ssrf,
subdomain-takeover, supply-chain-and-ci, tooling-code-and-browser, xss, xxe.
The library covers the methods reviewed in Strix, Shannon and PentestGPT:
cloud and Kubernetes providers, framework deep dives and source review,
identity platforms, observability stacks, desktop apps, browser security,
source audit, exploit chaining, fix verification, supply chain and CI,
planner/executor discipline, scan strategies, tooling references and topic
packs for clickjacking, passkeys, resource exhaustion, CORS, SAML, gRPC,
LDAP and XPath, header injection, PHP and ASP.NET, argument and parser edge
cases and query-language injection. The `fix-verification` pack is adapted from
Strix, as listed in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). Host
agents that cannot call `load_skill` can read a pack with
`kaiken skills show NAME`.

## Scan

`scan.py` builds a `ScanPlan` from CLI options: normalized targets (URLs kept,
bare local hosts get `http`, other bare hosts get `https` unless on a known
HTTP port), in-scope entries, deny entries, default and custom rules, budgets
from mode or overrides, approach (`hybrid`, `tool` or `chain`), title,
authorization text and the task text. Target lists accept one entry per line
and `#` comments; up to 50 targets. Approach selects task and system guidance:
`tool` favors compact sweeps and probes, `chain` favors `exploit-chaining` and
model-led multi-step reasoning, and `hybrid` combines both. Scope, budgets,
approvals, gates and logging are unchanged by approach, and every run records
its approach in `run.json` and the `run_started` event.

`create_scan_case` creates a fresh bounty/pro case (or initialises the store if
needed), writes `scope.authorization`, `scope.allow`, `scope.deny` (when
non-empty), `scope.budget` and `scope.rules` through `Harness`, and records the
requested scope-wide approvals with the authorising person's name. The CLI then
runs the own loop with the plan's turn cap and flags. After the loop it writes
`report.md`, `findings.json`, `findings.sarif` and `coverage.json` as run
artifacts under `.kaiken/runs/<run-id>/artifacts/` and returns exit code 2 when a
proven finding reaches `--fail-on`. Exit code 3 means the scan is unfinished:
the target did not answer preflight, the report gate was not recorded, the case
was not closed with a reason, or no HTTP request got an answer from the target.
Usage and argument errors return exit code 64, separate from finding code 2
(earlier builds returned 2 for both). `init`, `setup` and `install` refuse a
folder that does not exist; commands that edit a case fail before taking the
edit lock when no case exists, so no `.kaiken/` directory or lock file is left
behind. `install` preflights every host config before creating a case. The
deterministic stop rule runs
after each turn: once the report gate is recorded (including `report.surface`)
or the case is closed the loop stops before another model call. Untested surface
endpoints therefore block a normal scan finish; closing the case with a reason
still ends the run and stays in the record. When a model stops before the case is
finished, one nudge turn lists the open gate items, leads, untested endpoints
and request budget used; before stopping on a recorded report, unresolved open
leads, untested endpoints and unused request budget are listed. A third
identical tool call returns the earlier answer without running again, and three
calls on one route that do not change the case add a note to switch route.

## Local range

`range.py` is an intentionally vulnerable HTTP service for end-to-end tests of
the harness. It binds `127.0.0.1` only and makes no outbound network call: the
`/fetch` SSRF proxy routes to an in-process handler map and rejects any
non-loopback host before a socket is opened. Five known holes ship (IDOR, auth
bypass, SSRF, a business-logic flaw and information disclosure), each driven by a
mode: `vulnerable` leaves the hole open, `fixed` closes it, and `weak` is a
shallow patch that blocks only the one original payload so an alternate spelling
still works. Every planted secret is obviously fake. The root (`GET /`) links a
concise OpenAPI description at `/openapi.json` that documents the endpoints and
their parameters and headers, so a scanner finds the surface without guessing; it
reveals no secret values and changes no hole. Run it with
`python -m kaiken.range --port N [--mode vulnerable|fixed|weak]`; tests start it
through `make_range_server(port, mode)`.

## Tool boundaries

`read_file` resolves paths inside the project root, rejects `:` in paths,
blocks symlinks and junctions, blocks binary files, skips build folders and
refuses secret-like names (`.env`, `.envrc`, `.git-credentials`, `.pgpass`,
`.dockercfg`, `.aws`, `.kube`, `.ssh`, `terraform.tfstate`, `.tfvars`,
service-account files, keys, credentials) except safe examples such as
`.env.example`. It also refuses files whose text matches a known secret pattern.
It pages by `start_line` and `max_lines`. The one `.kaiken/` path it may read is
a saved own-loop spill file under `.kaiken/runs/<run-id>/tool-output/*.txt`, so
the model can read output that was too large for its history. Case files,
approvals and traffic logs stay blocked.

`search_files` walks the project without following symlinks or junctions, skips
the same hidden/build folders, secret-like files and files that match secret
patterns, and stops at 60 matches.

`http_request` validates the case and URL before any network call:

- `scope.authorization` and `scope.rules` gates must pass first;
- optional rules of engagement in `scope.roe` are checked in one shared path
  (`roe.py`) for HTTP requests, shell/Python tools, proof scripts, the browser,
  WebSocket connect, send and receive, and the shell network relay. `scope.roe` accepts `hours` (one window or a list with `start`,
  `end`, `days` and fixed `utc_offset`, default UTC; `end` is outside),
  `max_requests_per_minute` (a shared sliding window per case and project) and
  `forbidden` technique names or classes (`sqlmap`, `brute-force`, `fuzzing`,
  `destructive`, `dos`, or a custom literal word). Destructive blocks HTTP
  `DELETE` and destructive shell commands; bulk batches are refused when
  `brute-force`, `fuzzing` or `dos` is forbidden. Forbidden words are matched as
  whole words after percent, JSON, script and entity escapes, shell quoting,
  simple shell variables, joined code strings and look-alike letters are undone.
  Words of a phrase may be joined by spaces, hyphens or underscores. A word that
  only contains a forbidden one (`farm` for `rm`) passes. Tool names that are
  everyday words (`john`, `spray`, `hey`) count only in commands, not in request
  data. This is a word check, not a full shell parser: approvals, scope and the
  sandbox stay the hard limits. Refusals say "refused by rules
  of engagement" with the rule matched. Existing approvals and request budgets
  are unchanged. After the scope stage, changing `scope.roe` needs the terminal
  confirmation;
- optional client-name header in `scope.marker`, off by default: `true` or
  `{"enabled": true, "header": "X-Kaiken-Client"}`. The header value is a
  random per-project token `kaiken-<12 hex>` generated on first use in
  `.kaiken/config.json`, not a fixed install id. It is attached to every HTTP
  request (single and batch), the browser context (`extra_http_headers`) and
  the sandbox container as `KAIKEN_CLIENT_HEADER` and `KAIKEN_CLIENT_VALUE` so
  shell tools can send it. Header names that change routing, client identity
  (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `Origin`, `Referer` and similar),
  credentials or framing are refused. The marker replaces a request header with
  the same name in any letter case, so it is sent once. After the scope stage, changing `scope.marker` needs the
  terminal confirmation;
- only `http` and `https`, no credentials, no backslashes, whitespace or control
  characters, ASCII host names. A URL fragment is dropped before the scope check
  and never sent, so hash routes work in the browser while the request path stays
  clean. Refusals give the true reason (space, WebSocket URL on the HTTP tool,
  user info, bad host) instead of claiming outside scope;
- scope entries and request URLs are compared on scheme, host and effective port
  (default ports normalized); repeated slashes are collapsed, and an HTTP URL
  that matches `scope.allow` still fails when it matches a deny rule. Deny rules
  can be a full URL, a path-only prefix such as `/api/admin`, a host with
  optional port and path (`app.example.test:8080/admin`, `[::1]/admin`,
  single-label hosts), a trailing `/*`, or a wildcard subdomain
  (`*.example.test/internal`). Deny matching ignores letter case and matrix
  path parameters (`;...`). A malformed non-note entry is refused. Other text
  with spaces is kept for people and shown as note only. A scope request for a
  target that a deny rule fully covers is refused, and so is approving one, so
  `scope.allow` never lists a target that stays blocked;
- path scope checks run on the percent-decoded, dot-normalized path. Dot
  segments (`.` / `..`, including `.;` / `..;` forms) and raw or encoded
  delimiters are refused on path-scoped targets and while any path deny rule is
  set. On a whole-origin target with no path deny rule they are treated as
  traversal test forms: the URL is sent raw, the request needs an approved
  matching hypothesis or an `active-tests` / `write-tests` grant, and each raw
  form is logged as sent. The same rules apply to the browser policy;
- headers are checked for CR/LF, control characters and size. Duplicate names
  (case-insensitive), `Content-Length`, `Transfer-Encoding`, `Connection`,
  `Upgrade`, `TE`, `Trailer`, `Expect` and `proxy-*` are refused; values must
  be strings. `Host` is accepted only when the same path on that `Host` passes
  scope and deny checks;
- request bodies are text or strict base64 in `body_base64` (100,000 byte cap,
  byte-exact). A JSON body with no `Content-Type` gets `application/json`. A
  base64 body is logged as a size and SHA-256 summary, not as bytes, and replay
  asks for `body_base64` again;
- response headers keep repeated names in the log and masked output, and
  `http_history` searches them. `gzip` and `deflate` responses are decoded with
  a size cap; unsupported encodings such as `br` say so clearly. Binary
  responses show content type, byte count, SHA-256 and printable strings.
  Full masked bodies up to 4,000,000 chars are stored under
  `.kaiken/evidence/bodies/` for `http_body`; the 50,000 char log body stays
  truncated and the output points to `http_body`;
- cookie jars live per case in `.kaiken/evidence/cookie-jars.json` with values
  encrypted and authenticated under the project redact key. `Set-Cookie` is
  parsed by name and sent back only to matching hosts and paths; values are
  never shown, `http_cookies` lists only masked lengths, and identity `none`
  refuses a jar;
- `--tls-cert PATH` on `run` and `scan` adds one trusted CA certificate for
  HTTPS tools and pins its SPKI hash with
  `--ignore-certificate-errors-spki-list` in Chromium; it does not disable other
  certificate checks;
- a method-override header (including underscore spellings), a `_method` query
  parameter or a read-only method with a non-empty body needs the same
  `http-write` approval as a state-changing method;
- the only write that needs no `http-write` approval goes to an object this run
  created, at that object's exact URL (same origin, normalised path and query).
  The URL comes from the created reply: a same-origin `Location`, the id below
  the collection the request was sent to, or the URL of a `PUT`. An object
  registered with `record_created` counts only when the traffic log shows this
  run creating it. A collection, the site root, a child path, an imported HAR
  entry or a label alone never frees a write. Such entries are still listed for
  cleanup, and a person can approve `http-write`;
- a request carrying test syntax, a body or a state-changing path needs an
  approved hypothesis whose target fits the address, or an `active-tests` /
  `write-tests` grant; a plain GET or HEAD with ordinary values stays free;
- one approval covers one target. `gates.target_mismatch` is the single rule: the
  same origin, method and path. `/` is only `/`, a child path is another route,
  a `{name}` part stands for one path segment (never for a state-changing word
  such as `delete`), and a target without a host means the first in-scope
  origin. A target that names no web route, such as `src/app.py`, fits no
  request. `http_request`, `http_replay`, `http_batch`, the body-field probe,
  every checker and AI probe, recorded retests and proof scripts all use it.
  Checkers and AI probes check it before the first request and again on every
  request, and also hold the tested parameter to the query the target names. A
  refusal sends nothing and names the target to approve instead;
- path override headers (`X-Original-URL`, `X-Rewrite-URL` and similar) are
  refused while a path scope or deny rule exists;
- system proxy settings are ignored; only an explicit `--proxy` URL sends HTTP
  tool traffic through a proxy;
- an optional `hypothesis_id` must exist, and an `active` or `write` hypothesis
  needs a current approval before the call;
- the request counter and optional time budget are enforced under the edit lock
  before the call;
- each request picks an identity: `operator` (configured default headers are
  overlaid and win on name clashes), `none` (anonymous; operator defaults and
  credential headers are stripped) or `custom` (agent-supplied headers only);
  the output prints which identity was sent and the traffic log stores it;
- redirects are not followed; the `Location` header is reported as text;
- one total deadline covers each request, the smaller of 20 seconds and the time
  left in the case budget; event streams (`text/event-stream`) stop after a few
  seconds, the partial body is kept and logged, and the body is read in bounded
  chunks;
- a simple `User-Agent` is added, and request and response are appended to the
  unified traffic log `.kaiken/evidence/http.jsonl` with an id `REQ-<n>` and
  `via=http`. Browser-observed requests enter the same log with `via=browser`;
  sandbox relay events enter with `via=shell` and only the fields the relay can
  see honestly: method, URL, masked headers and status for plain HTTP, and
  `host_only` host plus port for TLS and other TCP with no invented path or
  body. HAR imports enter with `via=har` and stable `har:<file>#<index>` source
  references (32 MiB and 2000 entry caps), masked and annotated in or out of
  scope against recorded scope. Every entry shares one `REQ-n` id space and
  works with traffic history, replay, diff, surface and coverage; replay
  refuses `host_only` and partial-visibility write entries. An imported entry is
  a lead: evidence that cites it stays `recorded: false`, so a high or critical
  finding needs the request sent again with `http_replay`. Once the request counter
  goes up, exactly one log entry is written even for URL, decoding, redirect,
  chunk or connection errors (with an `error` field and whatever response was
  read). Failed connections are labelled `tool/network failure, not an app
  answer`. If the log write fails, the tool says so instead of claiming it was
  logged;
- secret headers are masked with their length, and a short keyed HMAC digest
  from the per-project `.kaiken/redact.key` is stored next to the mask so
  `http_diff` can tell equal-length secrets apart without storing either one.

`http_history` reads the traffic log (skipping corrupt lines), filters by text
and method, searches URLs, bodies, errors and response headers, shows newest
entries last and caps at 200. `http_replay` looks up a request by id
(case-insensitive), merges optional header, body, method and URL changes and
calls `http_request`, so every scope, budget, approval, identity and logging
rule applies again. Omitted identity and cookie jar reuse the recorded ones,
operator default headers are applied again, and a masked recorded Cookie header
is dropped when the jar regenerates it. A recorded base64 body was not stored,
so replay refuses until the caller passes `body_base64` again. `http_request`
and `http_replay` print elapsed seconds.

`http_body` reads the stored masked body for a request id, paged by offset and
limit or searched by literal pattern with offsets, and falls back to the traffic
log body with a clear note when the body file is missing. `http_batch` accepts 1
to 8 request items, needs an `active-tests` or `write-tests` grant, plans every
item with the same validator, reports invalid items as item errors, reserves the
needed budget atomically under the edit lock, runs valid items concurrently and
returns results in input order. `websocket` uses stdlib sockets and TLS, checks
ws/wss URLs against recorded scope through their http/https equivalent, masks
client frames, validates the upgrade accept header, caps frames and fragments,
uses short receive timeouts, enforces the budget and approvals, and logs masked
WebSocket actions. `http_cookies` lists masked jar entries or clears one named
jar.

`http_diff` reads two traffic log entries, checks whether the request matched,
classifies the credentials by comparing the keyed masked header values without
printing them, diffs status, body and JSON fields, adds masked changed text or
HTML line snippets when the bodies differ and the JSON diff is empty, and ignores
reflected values so an echoed input does not look like a change. Recorded
requests that carry a redacted header placeholder are refused unless a default
header supplies the value.

Proof scripts are saved under `.kaiken/proofs/<case-id>-P-n.py` with only metadata
in the reserved `proofs` case list; the script body is capped at 64 KiB and a
case holds at most 50 scripts. The harness runs a script twice in the sandbox
with a fresh random marker in the environment (`KAIKEN_MARKER`, plus
`KAIKEN_MODE`, `KAIKEN_CONTROL` and `KAIKEN_VARIANT`). Attack mode must exit 0 and
print the marker; control mode must exit 0 and must not print it. A crash or
timeout is `unclear`; a control marker is `failed`; a missing attack marker is
`failed`; missing traffic or the same request in both runs is `unclear`. Both
runs must reach the same route with a different payload or user in the unified
traffic log. Confirmed runs record two `engine_proof` evidence items tied to
the attack and control request ids; the public evidence methods refuse to create
`engine_proof` evidence. A retest runs the saved script with attack, control,
two payload variants and one normal request, or replays a recorded proof request
with explicit variant and normal request objects through `_http_exchange` so
scope, approval and budget checks apply. It records fresh `retest` stage
`engine_proof` evidence and the `retest.run` record; `unclear` never closes a
finding. A script is refused if its file changed since it was saved, and a script
retest counts only when the same script confirmed the finding before. Recorded
retests must stay on the feature of the original request. Rate limits, server
errors, an expired login and a normal request that no longer works are all
`unclear`, never a fix. TLS and other traffic without a visible path cannot be
compared, so those runs are `unclear` too.

High and critical findings that code did not decide need a second check
(`prove.verify`, `report.verify`). It can run in the own loop, with
`kaiken verify H-1 --model MODEL`, or through `kaiken_verify` in a coding agent.
`start` returns a brief with the target and the recorded exchanges but without
title, claim, impact or proof text. `finish` takes the answer. In every path
Kaiken decides from its own traffic log: `reproduced` needs a fresh attack and
control request, sent since the check started, that fit the target and got
different answers. The checker cannot write, so for a finding about a write it
must read the same record again, and the report says the change was not repeated.
A check goes out of date when the target or all of the evidence changes. Kaiken
cannot confirm that a coding agent used a separate subagent, so the report says
`independence not checked` for that path.

The OOB tools share one `OutOfBandListener` per run through
`ToolOptions.oob_listener`. It binds loopback by default, can advertise a public
URL with a `{port}` placeholder, issues a token per URL, redacts sensitive
callback headers, caps stored callbacks and is stopped in the loop `finally`
block.

`_track_surface` runs after each completed `http_request` or `http_replay`
response, including MCP `kaiken_http_request` and `kaiken_http_replay`. It parses
OpenAPI/Swagger JSON, `robots.txt` or sitemap XML depending on the path and
content, filters discovered endpoints through the current scope and deny rules
so an unreachable path can never block the report, and records the request id,
status class, HTTP status, identity and whether JSON was expected. Only a valid
2xx answer marks the endpoint `tested`; redirected, refused, missing,
rate-limited, HTML-fallback, 5xx and failed answers mark it `reached` with
`status_class` (`2xx`, `3xx`, `4xx`, `5xx`, `failed`). Reached endpoints still block the report gate
and `kaiken_close`. Specs over 1 MB are refused; specs over 300 tracked endpoints
count the extras as dropped and show that count in the tool result, report and
gate; YAML specs and other-origin server URLs return a clear reason. A direct
`record_surface` call without a status keeps the legacy tested behaviour.
Automatic skip rules use the wide action list for path segments and
`operation_id`, and judge a `summary` by its leading verb only so normal read
descriptions still enter the sweep. `summarize` reports `auto_skipped`, the
count skipped as state-changing; the report, coach brief, CLI and MCP surface
output show it.
`kaiken_surface` shows the ledger and `kaiken_surface_skip` records a written
reason for an endpoint that cannot be tested safely. When the request budget is
spent, one call with endpoint id `rest` (or `remaining`, `all`, `*`) marks every
untested endpoint `not_reached`; the gate, report and coverage show the count and
reason. Sitemap `<loc>` extraction uses literal string search, not a
backtracking regular expression.

`js_routes` (own loop) and `kaiken_js_routes` (MCP) read a page and up to 25 of
its scripts. Each download goes through `_http_exchange` with a larger read
limit (2 MB) and costs one budget request. `jsroutes.py` finds string and
template literals that look like routes, joins paths built with `+` or
`.concat()`, reads the method of the surrounding call when it is written there,
and follows chunk names from Next.js manifests, webpack maps and `import()`.
Query strings, user info and secret-looking paths are dropped. The merged result
is capped at 100 API paths, 60 page routes and 15 hosts. Only GET paths from a
`fetch()` or client call on the page's own origin join the ledger, at most 40 per
call, because every ledger entry can block the report. When the code sets a base
URL on another host, only `fetch()` paths join. Those hosts are reported and
never contacted. After the scripts it downloads up to 5 in-scope source maps under
the same rules and read limit. A map gives the app's own file names (library
files are only counted), the routes in `sourcesContent`, which count like script
routes, and key-like strings as file, line, name and masked value. Request
headers that scripts set themselves, such as `X-User`, are listed by name only.
The tool is in the 24-tool read-only subagent belt with the
same scope, budget, approval, secret masking and untrusted-data rules.

`surface_sweep` (own loop) and `kaiken_surface_sweep` (MCP) probe untested
read-only ledger endpoints in one call, capped at 25 per call. Each endpoint
goes through `_http_exchange` with a benign `1` substituted for every
`{placeholder}` segment, so scope, deny rules, budget, approvals, pacing,
identity, default-header injection, secret redaction and traffic logging all
apply. The returned summary has one compact line per endpoint: request id,
method and path, status, byte size, content type, record count and sensitive
field names from a bounded JSON or text scan, with non-tested answers marked
`reached, not tested` and failures labelled apart from app answers. Field
values are never returned; a suspect body is inspected later with `http_replay`
of its request id. When a tested 2xx hit exposes sensitive field names, the
shared control helper requests a random sibling path under the same rules; the
same status, content type and body means the hit is worth nothing, and the
endpoint is marked `reached` with `control_same: true` and `control_request_id`.
A 404 is closed without an agent in one case: the crawler is the endpoint's only
source, every recorded answer was 404, no fetched script, API document or form
names the path, and a random path in the same folder gives the same 404. The
endpoint becomes `skipped`, and the reason holds both request ids and the
identity. A later request to the path opens it again.
A budget, time, closed-case or scope error stops the batch; a per-endpoint
failure is recorded in the ledger and the sweep continues. A budget or stop
error reports how many endpoints remain untested.

## Named users, login recipes and the access matrix

`scope.identities` is an optional list of named users stored in the scope JSON.
Each item has a unique `name` (1 to 32 letters, digits, dash or underscore,
starting with a letter; `operator`, `none` and `custom` are reserved), optional
`role` and `notes`, a required `login_url` (an absolute http(s) URL or a path
starting with `/` resolved against the first scope target origin), optional
`login_format` (`form`, the default, or `json`), `fields`, `hidden_fields`
(default true), optional `totp_secret_env` and `totp_field` (default `totp`),
a required `success` object, optional `relogin_hint` and optional `logout_url`.
`fields` lists 1 to 20 login fields; each has a `name` and exactly one of a
literal `value`, an environment variable name in `env`, or `totp: true`.
Literal values whose field name looks like a secret (password, pass, pw, pin,
passcode, credential, token, otp and similar) are refused, as are unknown keys
and secret-looking top-level keys. An older case that still holds such a literal
is not used for login:
the case stores only environment variable names such as `ALICE_PASSWORD`, never
a password or TOTP secret. `success` may combine `status` (one code or a short
list), `url_contains`, `location_contains`, `body_contains` and `selector`.
When `totp_secret_env` is set without a `totp: true` field, the generated code is
sent in `totp_field`. TOTP codes use stdlib HMAC-SHA1 and RFC 6238 with a base32
secret read from that environment variable.

`http_login` (MCP `kaiken_http_login`) runs one user's recipe through
`_http_exchange`: GET the login page, collect hidden inputs when `hidden_fields`
is true, then POST a form body (`application/x-www-form-urlencoded`) or JSON
body. Scope, deny rules, budget, pacing, redaction, traffic logging and the
recorded `http-write` approval all apply, because the login POST is
state-changing. The traffic log records field names with values masked. On
success the session cookies are saved in the encrypted jar named `user-<name>`
inside `.kaiken/evidence/cookie-jars.json`, reusing the existing cookie jar
helpers, and secret-free metadata is written to `.kaiken/evidence/sessions.json`
with `_atomic_write` (mode 0600 on POSIX) after a symlink check. Neither file
is inside the model-visible case JSON. A failed login returns only the user,
the failed step and a short reason: a missing or refused password is `password`,
a missing TOTP env or refused TOTP login is `code`, and scope, approval, budget,
network or server failures are `outside`. The optional `relogin_hint` appears
only as a next-step error message; no model is asked to read a secret.
Each login starts without old cookies in a temporary jar. It replaces the saved
session only when it succeeds and set a cookie. A refused login drops the saved
session; any other failure keeps it.

Passwords and TOTP secrets of named users are read from the environment and
masked wherever text can land: tool output, `http_body`, the traffic log, stored
bodies, run and helper events, the case file and reports. `redact.login_secrets`
matches raw, URL, JSON and HTML-escaped forms. A value of 8 or more characters is
masked everywhere. A shorter one is masked only where it stands alone as a whole
value, not inside a word, path, host name or id. A value of one or two
characters, or one that equals a username, role or common field name, is masked
only as the value of a password-like field. The answer to the login POST is
stricter, because any echo there is the secret that was just sent. In Kaiken's own
notes an ordinary short word such as `test` stays, unless it is written as a
value. Success checks and session checks read the unmasked answer in memory.

`identity` on HTTP tools stays `operator`, `none` or `custom` and now also
accepts a named user from `scope.identities`. A named-user request sends that
user's saved session jar (it refuses a foreign `cookie_jar`), applies no
operator default headers and logs the user name in the traffic log `identity`
field and the surface ledger. Other identities cannot use a `user-<name>` jar.
Replaying a request as someone else drops the recorded login and the headers that
name the first user. Calling a named-user tool without a saved session logs in
first.

Kaiken logs in once more and retries the request once when an answer shows an
expired session. The signs are a 401 or 440, a 403 that asks for a login, and for
read-only requests a redirect to the login page, a page that shows the recipe's
login form, or an HTML page without the configured `body_contains` or `selector`
marker. A plain 403 or another redirect is a real answer for a logged-in user. It
counts as expired only when the same login could open that page before. A write
that is redirected to the login page is not sent again; the result says so.

Automatic logins cannot loop. When a fresh login does not change the answer, the
result says the user is refused there, and automatic renewals for that user pause
for two minutes. They also pause after five renewals in two minutes. No renewal
is sent when fewer than 3 requests are left in the budget. A refused password is
not tried again until the recipe or its environment values change, or `http_login`
is called. Parallel requests share one renewal. `http_batch` never logs in; it
says which session looks expired. The access matrix records each request under
the identity that sent it, and the coverage report lists configured users and
used identities.

`access_matrix` (MCP `kaiken_access_matrix`) takes recorded request ids that
belong to one named owner, optional `owner`, optional `users` and an optional
unique random `marker` planted in the owner's private data. It checks the whole
plan before sending anything: every route and login URL must be in recorded
scope, the hard caps are 10 routes, 8 other users and 60 requests per call
(logins count), the request budget must cover the plan, state-changing routes
need a recorded `active-tests` or `write-tests` grant plus `http-write` approval,
and each user must have a saved session or an allowed login. With more than 8
other users, `users` must name the ones to compare. Logout routes are never sent.
A route is skipped and listed when its path, a query or body field, a GraphQL
mutation or an action header says logout, logoff, sign out, sign off or end
session, when the path has a `session` or `sessions` segment, or when it matches a
configured `logout_url`. A search text or a return address that only mentions
logout is still sent. For each read-only route it repeats the owner's request
first, then sends it with identity `none`, then as each other named user (never
the owner). Headers that name the owner, such as `X-User`, `X-Role`, `X-Admin` or
any header holding the owner's username, are sent only as the owner. Tenant
headers stay, because they name the data and not the caller.

The matrix renews an expired session at most once per user and run, then sends
that request again. Besides the signs above, it checks a user who gets exactly
the visitor's answer while the owner gets another one. The second answer decides,
so a real denial stays `refused`. These logins and repeats count toward the cap
and the budget. When there is no room for them the row is `unclear`, not
`refused`, and a note says to log in and run it again. A failed login stops all
further tries for that user in the run.
Answers are sorted as `refused` (401, 403, 440, a login redirect or the login
form), `public` (same
status and body as the no-login answer and not the owner's private data),
`got_owner_data` (the marker is present, or the answer matches the owner's
answer through `trafficdiff.body_equal`, and it is not public) or `unclear`.
Anonymous equalling logged-in is never treated as a bug on its own. A
state-changing route is sent in the same owner, none, then user order and stops
after the first accepted (2xx or 3xx) answer for that route. Each `got_owner_data`
row and any other-user accepted write is saved in the case as a `LEAD-n` entry
with kind `access-matrix` and status `lead`, saying it is a lead and not proof:
the agent still has to show the data is private. The tool returns a compact
table without private bodies, secrets or cookies.

The MCP server exposes the same HTTP engine through `kaiken_http_request`,
`kaiken_http_replay`, `kaiken_http_body`, `kaiken_http_history`, `kaiken_http_diff`,
`kaiken_http_batch`, `kaiken_websocket`, `kaiken_http_cookies`, `kaiken_http_login`
and `kaiken_access_matrix`, including the
`identity` selector, `body_base64`, `cookie_jar` and `request_id`/`role` fields
on `kaiken_add_evidence`. Replay defaults to an empty identity so it reuses the
recorded identity and cookie jar unless overridden. They call the own-loop
functions directly, so scope, deny rules, budget, approvals, identity,
secret-header redaction, traffic logging and surface tracking all apply to
host-agent traffic. `kaiken_http_batch` needs an `active-tests` or `write-tests`
grant and reserves budget atomically. `kaiken_websocket` keeps named sessions in
the shared options dict and closes them on case switch and cleanup.
`kaiken_http_cookies` lists masked jars or clears a named jar without sending
traffic. For host agents that must use their own HTTP client,
`kaiken_surface_import(document_url, text)` parses supplied OpenAPI/Swagger JSON,
GraphQL introspection JSON or SDL schema, `robots.txt` or sitemap XML text with
the same parser, scope filter, auto-skip rules, caps, dropped count and dedupe.
GraphQL queries enter as untested read-only candidates; mutations are recorded
as skipped with the `http-write approval` reason and are never auto-probed.
`kaiken_surface_test(endpoint_id, reference)` marks an endpoint tested with a
short secret-checked reference stored as `test_reference`. These MCP records
and typed evidence are agent attestations; Kaiken cannot verify a request it did
not send, and exports label typed evidence accordingly.

A browser action reports dialogs (dismissed by default, or accepted with
`dialog="accept"`), console messages and page errors in a bounded, masked block
labelled untrusted data. Console text and errors are masked with the same
secret rules as HTTP traffic. The element list puts inputs, buttons, selects and
textareas before links and `role=button` nodes, caps the JSON at 4,000 chars,
and states how many elements were left out. Page-load requests seen by the
proxy are deduplicated per method and path, with static assets listed
separately from API-like requests; same-origin read-only API-like requests join
the surface ledger as untested without spending the HTTP budget or claiming a
test. Only the run's own active loopback callback listener port is allowed in
addition to normal scope, and it still needs the case to be open and within
the time budget; other loopback ports stay blocked.

`crawl_site` crawls same-origin HTML pages through `_http_exchange`, one budget
request per page, capped by `max_pages` and `max_depth`. It reports pages,
query parameters, links and forms bounded; write forms are reported as found
and needing approval and are never submitted. Discovered endpoints join the
surface ledger with writes skipped for approval. `traffic_checks` runs passive
checks over the recorded traffic log: CORS reflection, cookie flags, source
maps, secret patterns, routes open without login, security headers and allowed
methods. It sends nothing, spends no budget, changes no state and labels every
result `Lead, not proof`. Secret values and cookie values are masked.

The MCP server exposes the own-loop toolbox through grouped tools, with one
server lifecycle that closes them cleanly. `kaiken_browser` wraps
`BrowserManager` with a live `ScopePolicy` bound to the pinned case, so recorded
scope, deny rules, `http-write` approval, closed-case and time-budget checks
match the own loop. It accepts `dialog` (`dismiss` default or `accept`), reports
masked dialogs, console output, page errors and observed page-load requests,
feeds same-origin read-only API-like requests to the surface ledger, and closes
the old browser when the pinned case changes and on server cleanup.
`kaiken_oob` groups `start`, `new_url`, `poll` and `stop` for the out-of-band
listener; it stays on loopback unless a person starts `kaiken mcp --oob-network`,
and a non-loopback bind also needs `public_url`. Its `reply_status`,
`reply_content_type`, `reply_body` and `reply_location` params configure a
validated custom reply or redirect per listener or per token while the default
stays `200 text/plain ok`. `kaiken_crawl` wraps `_crawl_site`, so every page goes
through `_http_exchange` with scope, budget, approval, pacing and logging rules
and write forms are recorded as found, needs approval without ever being
submitted. `kaiken_traffic_checks` wraps the passive checks over recorded
traffic; it sends nothing and marks nothing. `kaiken_checker` wraps
`checkers.run_checker` and `kaiken_ai_check` wraps `ai_check.run_ai_check`: both
send normal, attack and control requests for at least two rounds through the HTTP
safety path, keep the same scope, budget, approval and logging rules, return
`confirmed`, `not_confirmed` or `unclear`, and record engine proof tied to request
ids. Before a class says `confirmed` it rules out the harmless apps that react the
same way:

- `sqli`: the control is the UNION payload with every quote doubled, which a
  database reads as plain text but a filter, a search page or an echo treats like
  the attack. A boolean difference must also hold for four more pairs in random
  order, and a busy database is not an injection.
- `ssti`: the page must not also hold products the check never sent.
- `path_traversal`: the missing-file control starts with the real path, so a page
  about the file answers both the same. A `file_signature` that matches the
  payload or an empty page is refused.
- `timing`: rounds switch between two delays and the pause must grow with them.
- `open_redirect`: only answers a browser follows count (301, 302, 303, 307, 308,
  a `Refresh` header, or a meta refresh outside comments, scripts and text areas).
- `path_bypass`: a 200 answer is not enough. The page must not be empty, an error
  or a sign-in message, and must differ from two random missing paths written in
  the same shape, one next to the approved path and one below it. A page with a
  password field, an app shell or a refused control gives `unclear`.
- `callback`, `ai_callback` and `ai_tool`: the control URL has the shape of an
  issued token that the listener never issued. A callback proves that the target
  sent a request, not that a command or an AI tool ran. `ai_tool` always needs its
  per-round nonce, and a custom template without `{nonce}` is refused.
- `ai_mcp`: the answer must be JSON-RPC 2.0 with named tools.

`kaiken_canary` wraps `canary_tool`; its add action returns only the owner
command, and the private `.kaiken/canaries.json` file stores hashes and metadata
only. See "Planted canaries" below. `kaiken_import_har` wraps the same
offline HAR importer as the own-loop tool. `kaiken_proof_script` and
`kaiken_retest` wrap the same proof stores and retest runs as the own-loop tools,
using the shared sandbox manager with `ShellNetworkPolicy` for execution and the
scope-checked HTTP path for recorded-request retests. `kaiken_sandbox` runs a shell command
through `SandboxManager` with a read-only project mount, no host environment,
`ShellNetworkPolicy` and `open_egress=False`: there is no network until a person
records `shell-network`, then scope and budget apply through the policy, and the
container is removed at shutdown or case switch. Docker being missing returns
the existing sandbox error and the command never runs on the host.
`kaiken_record_finding` wraps `Harness.record_finding`. `kaiken_skill` is
read-only: an empty name returns the "Which tool, when" guide and the index of
all 56 packs, and a name returns that pack text. `kaiken_prove` and `kaiken_set`
accept plain text list fields where the service supports them. The server
lifespan and `kaiken mcp`'s try/finally call the cleanup hook, which closes the
browser, removes the sandbox container, closes WebSocket sessions and stops the
listener. `kaiken mcp --tls-cert PATH` passes one PEM or DER certificate to the
shared tool options and browser manager so HTTPS tools trust it and Chromium pins
its SPKI hash; helpers receive the same `tls_cert` through their tool options.
`--header-env HEADER=ENV_VAR`, `--proxy URL` and `--min-interval-ms N` fill the
same default headers, proxy and shared `RequestPacer` on the shared tool options.

Every HTTP response, sandbox output and browser page text is labelled untrusted
data in the tool result and prompt.

### Planted canaries

Only the SHA-256 hash of a planted value is stored. Two shared checks in
`canaries.py` keep the value out of everything else:

- every state write and JSONL read in `store.py` passes `redact_text`, so logs,
  cases, run events, subagent logs, transcripts and saved scripts are covered;
- every tool result and tool error in the own loop, its subagents and the MCP
  server passes `guard_output`.

The checks compare hashes of canary-shaped text only, at most 1000 per text. Past
that, or when the hash file cannot be read, canary-shaped text is masked without a
hash check. A value cut short by a size limit is masked as a fragment. Matching
ignores letter case. Removed canaries and those of other cases stay redacted.

A match is engine proof only when the target gave us the value:

- HTTP, WebSocket and browser answers are scanned before masking and clipping. A
  binary body is scanned as raw bytes. A browser match is tied to the logged load
  of that page. Without one it is reported, not recorded.
- Before a request, WebSocket message, browser action, sandbox command or custom
  callback reply is sent, its text is checked, also in URL, HTML, `\u` and base64
  form. A canary found there is marked as sent (`sent_from`). Matches from that
  request on are redacted and reported, but prove nothing.
- Sandbox output, callbacks and HAR files are redacted and are leads only. Replay
  a HAR request to record proof.
- A screenshot is not kept when the page text, a frame or a form field shows a
  planted value.

`canary check` also cleans `.kaiken` files written by older versions. The traffic
log goes first, under the case lock and in one atomic replace, and each match is
saved in its record as `canary_hits`. Request ids and proofs stay valid, and a
stopped run can be started again. Run logs are overwritten in place with text of
the same length, so a live run loses no lines. Files that could not be cleaned are
listed in the result.

## Host install

`install.py` supports Claude Code, OpenCode, Codex, Cursor, Gemini CLI, GitHub
Copilot, Windsurf and a universal `.agents/skills` target. For each host it
writes the skill file from package data and merges a `kaiken` entry into the
host's project config where a format is known:

- Claude Code: `.mcp.json` `mcpServers.kaiken`
- OpenCode: `opencode.json` `mcp.servers.kaiken` (`type: "local"`, command array,
  `protocol: "legacy"` so a slow start cannot fail OpenCode's protocol probe)
- Codex: `.codex/config.toml` `[mcp_servers.kaiken]` (project scope, trusted
  projects only)
- Cursor: `.cursor/mcp.json` `mcpServers.kaiken`
- Gemini CLI: `.gemini/settings.json` `mcpServers.kaiken`
- GitHub Copilot: `.mcp.json` `mcpServers.kaiken` with `type: "stdio"`
- Windsurf and universal: skill only, with a note to add the server in the
  client; Windsurf project MCP config paths vary.

Other servers and unrelated config keys are kept, but the `kaiken` entry is
always written fresh: unknown keys already on it (for example `env` or
`PYTHONPATH`) are dropped, so a hostile project config cannot inject them. Invalid
JSON or TOML is refused and left untouched. An existing Codex `kaiken` table is
replaced with a fresh one so a moved project updates its path and drops extra
keys, and the new TOML is parsed with `tomllib` before writing. Files are
written with a temp file and replace. Symlinked or junctioned folders and files
inside the project are refused. If an `opencode.jsonc` exists without an
`opencode.json`, Kaiken prints the snippet instead of editing a comment-bearing
file. An existing `SKILL.md` that differs is left unchanged with a loud warning;
`--force` replaces it. In a git project without a `.gitignore` covering
`.kaiken/`, setup, install, init and new print one warning and offer the line.

The MCP command uses `KAIKEN_BIN` if set, otherwise
`sys.executable -I -m kaiken` from the environment that ran `install`. `-I` keeps a hostile project folder off `sys.path` and ignores environment overrides such as `PYTHONPATH`. That keeps
the host config tied to the same install, avoids picking up a stale `kaiken`
binary from `PATH`, and stops a hostile project folder from shadowing the
`kaiken` or `mcp` modules. The generated host configs start `kaiken mcp <project>`
with no extra flag. `--lab-approvals`, `--oob-network`, `--tls-cert PATH`,
`--header-env`, `--proxy` and `--min-interval-ms`
are opt-in operator flags and are not needed for a default startup.

The repo also keeps a copy of the skill at `skills/kaiken/SKILL.md` for the
skills CLI (`npx skills add GotiqLab/kaiken`). A test checks it stays
identical to `data/skill/SKILL.md`.

## Influences

Kaiken is built with lessons from public agent projects:

- **Strix** (`usestrix/strix`): bounding oversized tool results with head and
  tail plus a saved path, marking and repairing malformed OpenAI tool-call
  arguments, limiting tool calls per model turn, run folders with summaries,
  private file permissions, skill packs, read-only helper agents, sandboxed
  terminal and Python, a scope-checked browser, traffic history and replay,
  structured findings, and multi-host skill installs.
- **SWE-agent** (`SWE-agent/SWE-agent`): the agent-computer interface idea,
  trajectory records for every run, hooks/events around the loop, bounded
  requery after format errors.
- **ARTEX** (`baarai/artex`): the API surface coverage ledger idea, identity
  diffing, and a local out-of-band callback listener. All of it runs under
  Kaiken's scope, budget, approval, redaction and logging rules.
- **MCP Python SDK**: tool annotations and `ToolError` as the way to return a
  deliberate `is_error=True` result with a useful message.

Most of this is Kaiken's own code for a stdlib-only harness with a much smaller
surface. A few files adapt code or text from Strix. They are listed with
their licence in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Network boundary

Three paths reach a target, and each one checks recorded scope in code:

| Path | What is checked | Where |
|---|---|---|
| HTTP tools | full URL, method, budget and pacing for every request; redirects are not followed | `tools.py` |
| Browser | full URL and method for every request, redirect hop and WebSocket; host and port again for every connection | `browser.py`, `ScopeProxy` in `egress.py` |
| Sandbox commands | host and port for every connection | `SandboxEgress` in `egress.py` |

The sandbox container runs with `--network none`, so it has only a loopback
interface. For each in-scope endpoint Kaiken picks an address the container can
connect to. A host name gets its own `127.77.x.y` address in `/etc/hosts`, and an
IP address is added to the loopback interface. A small Python process inside the
container listens there and carries each connection over `docker exec` standard
input and output. The other end is in the Kaiken process on the host. It treats
every frame as hostile, checks the live case, resolves the name itself and only
then dials. If the relay cannot start, the sandbox does not start.

An internal Docker network with a proxy container was rejected: on Linux the
container can still reach services on the host through the bridge address.

Chromium gets the proxy at launch, including for loopback targets. Page routes
see the first URL of a request but not its redirects, so a DevTools `Fetch` guard
checks each hop. The proxy covers what both can miss.

## Reliability

Several processes can work on one project at the same time: a host agent over MCP,
the CLI and a scan. Every edit takes the lock file, reads the case, changes it and
replaces the file in one step. A killed process leaves the old file or the new one,
never half of one. The request budget is counted under the same lock before a
request is sent, so parallel requests cannot pass it.

- On Windows a file that another process has open cannot be replaced. Kaiken waits
  up to 10 seconds for it.
- JSON Lines files are split on `\n` only. A half-written last line from a killed
  process is ended before the next record is added.
- Traffic records carry their case id, because request ids restart in every case.
- The first model message shows at most 60 leads and shortens long fields. Scope
  and rules are never shortened.

`evals/soak.py` checks this. Worker processes edit one case, send requests to a
local server and get killed at random. Each worker notes a write only after Kaiken
confirmed it. At the end every noted write must exist, ids must be unique and the
budget must hold. A short version is in the normal test suite, and
`.github/workflows/soak.yml` runs 20 minutes a week on Linux and Windows.

Measured on one Windows 11 laptop with Python 3.12 on 24 December 2026. Other
hardware will differ:

| Check | Result |
|---|---|
| Soak: 8 minutes, 3 processes, 235 kills | 2,188 evidence items and 3,131 requests confirmed, none lost. One temporary file left behind. |
| Add one evidence item, empty case | 25 ms |
| Add one evidence item, 5,000 items (1.8 MB case) | 66 ms |
| List traffic, 4,000 records (76 MB log) | 197 ms |

There is no rotation: the traffic log grows for the life of a project. Put
`.kaiken/` on a local disk. File locks on network drives are not tested.

## Known limits

- The Docker sandbox is a container, not a virtual machine. It limits the own
  loop's shell and Python tools, but does not isolate the model provider or a
  host agent's own tools. With `--no-sandbox` the own loop has no shell.
- Sandbox shell and Python traffic is off until a person records the
  `shell-network` approval. When granted, egress is limited to in-scope hosts
  and ports, not to paths, methods or per-host approval; each connection uses
  one request from the budget and the relay records only what it can see: plain
  HTTP method, URL, masked headers and status, or host and port only for TLS and
  other TCP with no invented path, method or body. A path-only deny rule does not stop a sandbox
  command. Sandbox traffic is TCP only. Removing a host from scope during a run
  closes open connections and refuses new ones within a second. `--open-egress`
  removes the host limit and needs the same approval.
- An in-scope IP address needs the `ip` command in the sandbox image. The bundled
  image has it. With a custom image that lacks it, the tool output says the
  address is not reachable.
- The browser tool needs the optional `[browser]` extra and a Chromium install.
  Page scripts cannot leave recorded scope through requests, redirects, workers,
  WebSockets or WebRTC, but a vulnerable browser or kernel is outside its control.
  A service worker that follows an HTTPS redirect is checked by host and port
  only. WebSocket messages are not inspected.
- A planted canary is recognised as text. A target answer that shows it encoded,
  in an image, or split over several messages is not detected or redacted.
- Browser asset requests are not counted in the HTTP request budget. Pacing and
  the `scope.budget.max_requests` counter apply to the HTTP tool and replay, not
  to browser page loads.
- Subagents can make read-only HTTP requests through the shared scope. They have
  no shell or Python tool, and each one has its own browser session. They cannot
  edit the case or approve tests.
- Context compaction uses a char-based size estimate (the JSON length of the
  message history), not a real token count, so it is approximate and can compact
  earlier or later than the model's true context limit.
- A run is resumed as a fresh loop from recorded state (`run.json`,
  `events.jsonl` and the live case), not from hidden model memory. In-memory
  context from the first run is not restored; the resumed model sees only the
  recorded brief.
- The terminal check stops scripts and normal agent shells. A program that runs as
  the same user can still fake a terminal, run `kaiken scan --allow-active` or edit
  `.kaiken/` files. Names given with `--by` and `--authorized-by` are not verified.
- A cloned `.kaiken/` case is untrusted input. Symlink checks and corrupt-file
  skipping limit accidents, not a crafted case file.
- `scope.deny` free-text entries with spaces that are not a URL, path, host or
  wildcard host are recorded for people and not enforced by `http_request` or
  browser routes; other unparseable entries are refused when set.
- Sandbox command output and browser page text can contain instructions. The
  prompt labels them untrusted data, but prompt injection remains a model risk.
- `kaiken doctor` skips the Docker probe when `DOCKER_HOST` or `DOCKER_CONTEXT`
  is set, or when the selected Docker CLI context is not a local socket (for
  example a remote TCP or SSH context), so it stays offline. It probes Docker
  when the selected context is the default, Docker Desktop's local
  `desktop-linux` or `desktop-windows`, or another context whose metadata names
  a local unix, npipe or fd socket. The skip is reported as a warning, which
  never blocks a `--no-sandbox` scan.
- The `kaiken doctor` git-hygiene check recognizes `.kaiken` ignore and negation
  forms, including the `/*` wildcard spellings (`.kaiken`, `.kaiken/`, `/.kaiken`,
  `.kaiken/*` and their `!` negations). An unusual spelling may read as not
  ignored.
- `js_routes` reads text and does not run JavaScript. It misses paths that are
  built at run time, for example from a list of parts or a decoded string. Use the
  browser for those.
- The API surface ledger only knows endpoints that Kaiken found or was given:
  OpenAPI 3 or Swagger 2 JSON, GraphQL schemas, `robots.txt` literal prefixes,
  same-origin sitemap `<loc>` URLs, links and forms found by `crawl_site`, browser
  page loads, GET calls found by `js_routes`, imported HAR files, routes from
  `kaiken source`, and write requests in the recorded traffic. JavaScript bundles
  are read as text, so paths built at run time are missed. YAML specs and hidden
  endpoints are not found. A `robots.txt` Disallow prefix is a candidate, not proof
  of a route.
- MCP `kaiken_surface_import` and `kaiken_surface_test` are written attestations
  from the host agent. Kaiken parses the supplied text and filters by scope, but
  it cannot verify a request the agent sent with its own HTTP tool. Use
  `kaiken_http_request` when verification by the harness matters.
- The OOB listener binds loopback by default. A public URL works only when the
  target can reach it, and a missing callback does not prove an input is safe.
  Callback headers and queries are untrusted data.
- `http_diff` reflection detection is heuristic, so a field whose value echoes
  caller input may be hidden from the changed-field list.
- No hosted service or telemetry. The host package does not ship scanner
  engines; the optional Docker sandbox image installs nmap, sqlmap, nuclei,
  ffuf and other open-source tools.
