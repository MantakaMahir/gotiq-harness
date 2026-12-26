# Changelog

All notable changes to Kaiken are recorded here. Versions follow the project's
own alpha track.

## Unreleased

- Kaiken is now on PyPI. Install with `uv tool install "kaiken[mcp]"` or
  `pip install "kaiken[mcp]"`. The GitHub install still works for a pinned tag or `main`.
- The loop survives the real world better when it runs unattended:
  - A short provider outage no longer ends a run. After the per-request retries and
    model fallbacks are exhausted, the loop waits and retries the whole call a few
    times with capped backoff, logging each wait. It stays inside the time and cost
    budget, and after the cap gives up cleanly with the run summary saved, so the
    run can be resumed once the provider recovers.
  - The `database_url` secret mask is now linear. A hostile ~50 KB string took about
    5 seconds before and now finishes in milliseconds; what it masks is unchanged.
- `kaiken mcp` now stops with a clear error when the project folder does not exist,
  instead of starting on a new empty folder and quietly ignoring your real case.
- The Windsurf install note now shows the exact `kaiken mcp <project>` command to add.
- The browser-extra install hint now pins to the version you are running, not `main`.
- Smaller message fixes: the missing-model hint names a current model, and
  `kaiken retest` points at `kaiken proof list`.
- First-class CI: a composite GitHub Action at
  `.github/actions/kaiken-scan/action.yml` installs a pinned Kaiken release, runs a
  read-only, scope-gated `kaiken scan` against a caller-supplied scope, and fails the
  job with the real scan exit code. The provider and model are inputs; the model key
  stays a CI secret in the job environment and is never an action input.
- Copy-paste pipelines for GitHub Actions and GitLab CI in `examples/ci/`, and a new
  [docs/CI.md](docs/CI.md) that covers both, SARIF upload to code scanning (with its
  caveat) and the exit codes. No gate or default threshold is changed.
- When only the Chromium download is missing, the browser tool now says to run
  `playwright install chromium`. Before, it said to reinstall Kaiken. Thanks to
  [mobin14012](https://github.com/mobin14012) ([#10](https://github.com/GotiqLab/kaiken/pull/10)).
- Kaiken's own loop sends less text each turn and can do more in one turn:
  - Tool descriptions are about 20% shorter, with every safety rule kept.
  - The prompt asks the model to send independent calls together, up to 8 a turn.
  - A long gate warning is shown in full once, then by its first sentence while it
    is unchanged. `kaiken_check` always shows all of it. Blockers are never shortened.
  - The missing report fields message shows one call that sets them all. Setting
    `report` as an object now changes the given fields and keeps the others. `{}`
    clears it.
  - `map.assets`, `map.entrypoints` and `map.trust_boundaries` accept plain text,
    one item per line.
  - `kaiken_surface_skip` and `kaiken surface --skip` accept up to 25 ids that share
    one reason. Every id is checked first, so one bad id skips nothing.
- `js_routes` finds more in a page's code:
  - It reads up to 5 source maps that are in scope. It lists the original file
    names, adds the routes in the original code, and points at key-like strings
    by file, line and name. Key values stay masked.
  - It names other request headers that page scripts set, such as `X-User`, and
    says to test them for access control.
- `surface_sweep` closes a path itself when only the crawler suggested it and it
  gives the same 404 as a random missing path. The reason is recorded. Paths from
  API documents and page scripts still need a test or a reason.
- Internal code-quality refactors, no change to behaviour, gates or output:
  - The `run`, `run --resume` and `scan` commands now build their one shared
    `run_loop` call through a single `_dispatch_run_loop` helper, so each site
    passes only what differs and a new parameter is threaded in one place.
  - A resumed run reads its `run.json` once through the resume loader instead of
    re-opening and parsing the same file in two helpers.
  - `kaiken body-fields` now goes through a public `Harness.body_fields` method
    rather than importing a private tools internal from the CLI.

## 0.8.0 (alpha) - 2026-12-26

### New name

- Gotiq is now Kaiken, by Gotiq Labs. The package, the command, the MCP server and
  its tools, the skill, the `KAIKEN_*` settings and the `.kaiken/` case folder all
  use the new name. There is no `gotiq` command any more.
- To move a project: rename `.gotiq/` to `.kaiken/`, change the line in
  `.gitignore` and run `kaiken install` again. It lists what the old version left
  behind: the `gotiq` server in the MCP config and the `skills/gotiq` folders. Delete
  those. Every case command stops and says so when it finds an old case folder.
  Agents still cannot read the old folder.
- Proof scripts saved in an old case still work in a retest. They get the old
  `GOTIQ_MARKER`, `GOTIQ_MODE`, `GOTIQ_CONTROL` and `GOTIQ_VARIANT` names too.
- With `scope.marker` on, the default header is now `X-Kaiken-Client`. An old case
  keeps its token. If you gave a target owner the old header, set it with
  `scope.marker.header`.
- Entries for 0.7.0 and older keep the old name, because those versions use it.

### Command line

- A bad scan value, such as `--max-turns 0`, now returns exit code 64, as the help says.
  It returned 1 before.

### Finding more

- `js_routes` says when the page's scripts send a client key, and in which header, so
  the agent can call the API the way the page does. It never prints the key.
- `js_routes` tells the agent to read each source map it lists.
- The brief for a second check, and each gate message about a missing or wrong control,
  names the exact control request to send when the page itself is the leak.
- Kaiken's own control requests are no longer listed as refused requests to retry.

### Measured

- New benchmark: 75 Kaiken runs and 15 runs of the model alone on five practice apps,
  with every raw file. See [docs/BENCHMARK.md](docs/BENCHMARK.md).

### Model settings

- New setting `KAIKEN_REASONING_EFFORT` for OpenAI-style providers. Without it the
  server decides, and some proxies then use no reasoning at all. `run.json` records it.

### Masking

- A password inside an XML block with a user-like name, such as
  `<user><password>`, is now masked before it is saved.

### Proof, retest and second check

- New MCP tool `kaiken_verify`: a coding agent can pass the second check of a high
  or critical finding with a fresh subagent, without its own model key.
- A second check counts only when Kaiken's traffic log shows that it repeated the
  finding with its own attack and control requests. The report shows the result
  and who ran the check.
- When a second check stays unclear, Kaiken now says to keep a finding that a recorded
  request shows and to rate it medium or lower. Before, agents sometimes dropped it.
- Reports say "fixed" only for a retest that Kaiken ran for the reported finding.
  Rate limits, server errors, an expired login or a changed proof script give
  `unclear`, not "fixed".
- A finding that only read data is no longer refused because its text describes
  editing the request, such as setting a header or changing an ID. A claim that
  stored data was changed still needs recorded reads before and after.
- Imported HAR traffic is a lead. It no longer counts as recorded proof.
- Attack chains keep a proven power when an unrelated lead fails, and a finding
  that needs several others joins their chains.

### Coding agents

- `kaiken install opencode` now pins the MCP handshake. On a busy machine a slow
  start could leave OpenCode without any Kaiken tools. Run the install again to
  update an existing project.

### Knowledge packs

- The library now has 56 built-in skill packs. Nine missing topics were added:
  `clickjacking`, `passkeys`, `resource-exhaustion`, `cors`, `saml`, `grpc`,
  `ldap-and-xpath`, `header-injection` and `php-and-aspnet`.
- `frameworks-and-source-review` was merged into `framework-deep-dives` and
  `source-audit-playbook`. `observability-and-desktop` was split into
  `observability-stacks` and `desktop-apps`. `web-edge-cases` was split into
  `argument-and-parser-edge-cases` and `query-language-injection`, with weak
  password checks moved into `authentication-jwt`.
- Every pack has a short "With Kaiken" section naming current tools, a ready call
  and the approval rule (`http-write` for writes or bodies, hypothesis approval
  for active tests, never self-approve).
- Pack claims now match the sandbox image and Kaiken tools. Rewritten packs remove
  absent tools, state listener and egress limits, and fix the smuggling proof
  rule, regression test direction, cloud metadata and GCS facts, scan mode
  wording, host and path override wording, prototype pollution sink wording and
  CSRF proof page path.
- The five weakest packs and the JWT, OAuth, SQL injection and XSS packs were
  rewritten with payload shapes, expected results, proof rules, false-positive
  checks and primary sources.

### Security

- One approval covers one target. A test linked to a hypothesis must use the same
  origin, method and path as its target, and `/` now means only the root page.
  The HTTP tools, every checker and AI probe, retests and proof scripts share one
  check, and a mismatch is refused before anything is sent.
- Checkers no longer confirm on generic pages, login pages, error pages, fixed
  pauses or pages that change on their own. `path_bypass` compares the answer with
  random missing paths, and `ai_tool` always needs its per-round nonce.
- Sandbox network access is limited to recorded scope. The container runs with
  no network of its own, and a relay in the Kaiken process checks scope before it
  opens each connection. DNS, other hosts, other ports, the host machine, the
  local network and cloud metadata addresses are not reachable. Shell and Python
  traffic needs the `shell-network` approval, and each relayed connection counts
  toward the request budget.
- Scope and deny matching normalizes encoded, repeated-slash and dot-segment
  paths and refuses malformed entries. Requests ignore system proxy settings
  unless `--proxy` is passed, and path-override headers are refused while path
  rules exist.
- The browser no longer leaves scope through redirects, service workers,
  WebSockets or WebRTC. All Chromium traffic goes through a loopback proxy that
  checks scope again.
- Browser requests with state-changing methods now need the `http-write`
  approval, the same as `http_request`. Before this, a form post in the browser
  skipped it. Browser actions on a closed case or a spent time budget are refused
  before they run, including a snapshot of an already open page.
- An agent can no longer approve its own tests. `kaiken approve` needs an
  interactive terminal and a typed confirmation, and MCP `kaiken_approve` returns
  the command for the user instead of recording an approval. The confirmation is
  tied to the exact test and scope that were shown.
- Over MCP, scope cannot be widened after the scope stage. A case made by
  `kaiken_new_case` starts with its copied scope locked, a session pinned to a
  case past the scope stage starts locked, and the lock is stored with the case
  so a restart does not reopen it. The first case from `kaiken_init` can still set
  its scope, and adding deny entries or rules still works. A network tool called
  before the scope is usable (missing authorization, rules, an allow target or a
  request budget) is refused without storing the scope lock, so setup edits still
  work.
- An agent can no longer close a case while tracked endpoints are untested. Before
  this it could end a scan as "nothing found" after reading only the home page.
- The report gate scans every proven finding for secrets. Before this it scanned only
  the main one, although all of them are written to the report files.
- Evidence is grounded in the traffic log. Unknown request IDs are refused, and
  recorded evidence keeps a redacted request and response snapshot. High and
  critical findings need a recorded attack request and a distinct recorded
  control request that both got answers, fit the finding target, differ as
  requests (redacted identity headers are compared by keyed hash) and have
  different answers; otherwise the proof gate refuses the report. Typed evidence
  stays labelled `agent statement, not verified by Kaiken`, and recorded evidence
  says `recorded by Kaiken, conclusion by the agent` unless code decided the
  result. Findings about changed data also need recorded 2xx reads of the
  affected record before and after the write, each naming the test account that
  sent it, showing a real change with no other write in between; without that
  clean proof the finding stays `unconfirmed` and cannot be high or critical.
  A doubtful proven finding can be moved back to `unconfirmed` in one step.
- File reads and search results mask secret matches and skip secret-like files.
  Out-of-band callbacks are bounded and redact sensitive headers, redirects are
  not followed, and `install` and `setup` write a fresh MCP entry under `-I`
  isolation, warn when `.kaiken/` is not ignored, and leave a differing skill
  file untouched with a warning unless `--force` is passed.
- Evidence snapshots mask values of sensitive field names in JSON, form and
  header data before clipping, keeping the field name, length and first two
  characters. Snapshots are labelled `masked by Kaiken`, separately from the
  agent's redaction mark. Reports, exports and saved case files mask snapshots,
  including raw snapshots, free-text findings and traffic log records written
  by older versions. Keyed digests keep masked values comparable for proof
  checks. Malformed or truncated JSON containers, plain-text key/value pairs,
  headers and URL query, matrix and fragment parameters are masked too. Full
  private-key blocks (raw, escaped or cut off), XML element values, HTML input
  values with secret names and JSON inside JSON strings are masked. Secret
  fields always mask; identity fields keep booleans, numbers, short role names
  and test-user names, and field names match whole words so proof values stay
  readable and `user_agent` is not treated as a user field.
- Planted canary values are now redacted in every tool result and every `.kaiken`
  file, including browser text, dialogs and console messages, WebSocket messages,
  sandbox output, callbacks and HAR imports. Before this only HTTP answers were
  covered. `canary check` also removes values from older logs, stored bodies, run
  logs and case files, and keeps request ids and proofs.
- A planted canary counts as proof only when the target returned a value the tester
  had not sent. Before this an echoed request could be recorded as proof.
- Browser and WebSocket answers can now record canary proof. A screenshot of a page
  that shows a planted value is not kept.
- Passwords and TOTP secrets of named users are masked in tool output, the traffic
  log, stored bodies, run events, the case file and reports. This covers raw, URL,
  JSON and HTML-escaped forms and short passwords. More secret field names, such as
  `pass`, `pin` and `credential`, must now use `env`.
- An expired named-user session is also found when the target only redirects to its
  login page. Kaiken logs in once and retries once. A plain 403 stays a refusal, and
  automatic logins pause when they do not help, so they cannot loop.
- The access matrix holds its user cap when `users` is left out, skips a logout named
  in a query, body or header, renews expired sessions within its request cap, and
  sends headers that name the owner only as the owner.

### Added

- Tool-list size was measured with `json.dumps([tool.model_dump(mode="json",
  exclude_none=True) for tool in server.list_tools()])` plus the instructions:
  30 tools / 19,832 chars -> 35 tools / 26,172 chars (+6,340, +32.0%), while
  instructions shrank from 1,157 to 668 chars (total 20,989 -> 26,840). Nineteen
  new actions were grouped into five tools to keep the list small. The Phase 4
  additions measure 35 tools / 26,172 chars -> 41 tools / 33,087 chars (+6,915,
  +26.4%), with instructions unchanged at 668 chars (total 26,840 -> 33,755).
  New capabilities that already had a grouped home were added as parameters to
  `kaiken_http_request` and `kaiken_http_replay` (`body_base64`, `cookie_jar`,
  replay identity default), `kaiken_browser` (`dialog`), `kaiken_oob` (reply
  fields) and `kaiken_surface_import` (GraphQL docs). Six tools were added
  because they are separate capabilities with distinct side effects and safe
  defaults: `kaiken_http_body` (read-only stored body), `kaiken_http_batch`
  (network, needs active-tests or write-tests), `kaiken_websocket` (network),
  `kaiken_http_cookies` (local jar state), `kaiken_crawl` (network crawl) and
  `kaiken_traffic_checks` (passive, read-only). Grouping them into an existing
  tool would blur those side effects and approval rules. Own-loop tools are 38
  (41 with subagents, 43 with stop_agent and message_agent); the read-only
  subagent belt is 24. The Phase 6 additions (proof scripts, harness retest, HAR
  import, named-user login and access matrix) measure 41 tools / 33,381 chars ->
  46 tools / 38,594 chars (+5,213, +15.6%), with instructions unchanged at 668
  chars; own-loop tools are 43 (46 with subagents, 48 with stop_agent and
  message_agent). The checker, canary and AI probe additions measure 46 tools /
  38,594 chars -> 49 tools / 44,031 chars (+5,437, +14.1%), with instructions
  unchanged at 668 chars; own-loop tools are 46 (49 with subagents, 51 with
  stop_agent and message_agent). The created-object, body-field and
  scope-request additions measure 49 tools / 44,031 chars -> 52 tools / 46,813
  chars (+2,782, +6.3%), with instructions unchanged at 668 chars; own-loop
  tools are 49 (52 with subagents, 54 with stop_agent and message_agent). The
  blind verify and source-route additions measure 52 tools / 46,813 chars ->
  53 tools / 47,838 chars (+1,025, +2.2%), with instructions unchanged at 668
  chars; own-loop tools are 50 (53 with subagents, 55 with stop_agent and
  message_agent), and the gate list grows to 33 checks with prove.verify and
  report.verify. The second-check tool measures 53 tools / 47,838 chars ->
  54 tools / 50,134 chars (+2,296, +4.8%).
- New MCP tools `kaiken_http_body`, `kaiken_http_batch`, `kaiken_websocket`,
  `kaiken_http_cookies`, `kaiken_crawl` and `kaiken_traffic_checks`.
  `kaiken_http_request` and `kaiken_http_replay` accept `body_base64` and
  `cookie_jar`; replay now defaults to reusing the recorded identity and cookie
  jar. `kaiken_browser` takes `dialog` and reports
  masked dialogs, console messages, page errors and page-load requests.
  `kaiken_oob` takes validated custom reply fields, and `kaiken_surface_import`
  accepts GraphQL introspection JSON or SDL. `kaiken mcp --tls-cert PATH` passes
  one certificate to the HTTPS tools and browser manager, and helper options
  receive the same `tls_cert`. Open WebSocket sessions close on case switch and
  server cleanup.
- Browser event and page-load reporting: dialogs (dismiss or accept), console
  messages and page errors are masked, bounded and labelled untrusted; the
  element list puts controls first and states how many elements were left out.
  Page-load requests list static assets separately and feed same-origin
  read-only API-like requests to the surface ledger without spending the HTTP
  budget. While the run's own callback listener is active, the browser may
  reach that loopback port only, under the same scope, approval, closed-case and
  time-budget checks.
- OOB callbacks accept custom status, content type and bounded body or a
  validated redirect `Location` per listener or per token; the default stays
  `200 text/plain ok`, loopback binding and `--oob-network` rules are unchanged.
- `crawl_site` (MCP `kaiken_crawl`) crawls same-origin pages through the HTTP
  rules, records read-only candidates and reports write forms as found, needs
  approval without submitting them. `traffic_checks` (MCP
  `kaiken_traffic_checks`) runs seven passive checks over recorded answers,
  sends nothing, spends no budget and labels every result `Lead, not proof`.
  GraphQL documents parsed from the surface import path record queries untested
  and mutations skipped for approval, never auto-probed.
- MCP `kaiken_prove` accepts plain text `steps` and `evidence_ids`; MCP
  `kaiken_set` accepts plain text list fields and native JSON values; MCP
  `kaiken_record_finding` accepts plain text list fields where the service does.
- Reports list every approval and how it was given.
- `kaiken mcp --lab-approvals` lets an agent record approvals in a local lab. They
  are marked as not verified by a person.
- Sandbox command results for the ten toolbox commands include a short
  `Lead, not proof` summary of the useful output lines, both in the own loop and
  over MCP.
- `js_routes` (MCP: `kaiken_js_routes`) reads a page's JavaScript and lists the API
  paths, routes, other API hosts and source maps it names. It follows lazy chunks
  from Next.js, webpack and Vite builds under the normal scope, budget and logging
  rules. GET paths that clearly belong to the site join the surface ledger.
- The surface summary, report, coverage and CLI show how many endpoints were
  skipped automatically as state-changing. Path segments and `operationId`
  values keep the wide action list, while a `summary` is judged by its leading
  verb only so ordinary read descriptions are still swept.
- `kaiken run` and `kaiken scan` check target spelling, provider key, model and
  target answer before Docker or a model call, and each failure says what to fix.
- `evals/soak.py`: several processes share one case while some get killed, then
  every confirmed write is checked. It runs weekly in CI on Linux and Windows. The
  test suite now runs on Windows in CI too.
- HTTP responses that are an almost empty page with scripts point the agent to
  `js_routes`.
- `kaiken prove` takes `--severity` and `--severity-reason` (also in `kaiken_prove`).
  The new `report.severity` gate warns when a high or critical finding has no reason.
  Reports and `findings.json` show the reason.
- `stack_lab`: an evaluation target that looks like a Next.js and Supabase app.
- `evals/summarize.py` rebuilds the published benchmark table from the raw runs, with
  standard deviations and severity errors. The test suite rejects a table that does
  not match.
- A release workflow builds the packages twice and compares them, writes
  `SHA256SUMS` and a CycloneDX SBOM, and signs GitHub attestations. A version tag
  opens a draft release. `docs/RELEASING.md` explains how to verify a download.
- `--open-egress` on `kaiken run` and `kaiken scan` gives the sandbox a normal
  network for recon that needs one.
- Browser output lists what was blocked. `run.json` has a `network` summary with
  sandbox connections and blocked browser requests.
- The sandbox image includes nuclei templates, because sandbox commands can no
  longer download them. `kaiken sandbox status` says when the image needs a
  rebuild.
- CI proves both limits in a real container and a real Chromium.

### Fixed

- Scope allow entries with a trailing `/*` are read as the path in front of it,
  and entries that cannot match any request (bare host, `host:port`, `/api/*`,
  malformed wildcard) are refused with guidance before the scope can lock. No
  wider address is reachable.
- Private key blocks are masked whole, including escaped and cut-off forms, and
  secret values in XML elements, HTML inputs and JSON inside JSON strings are
  masked by field name. Identity proof values (`admin`, `role`, `user`, short
  role names, test user names) stay readable while secret fields are always
  masked, with whole-word field matching so `user_agent` is not treated as an
  identity field.
- On Linux the sandbox container and commands run with the project owner's
  UID/GID, never root, keeping the read-only mount and all limits; the bundled
  tool home is readable and its config directories are writable by that UID, and
  an incomplete gitleaks scan that skipped unreadable files says the result is
  incomplete.
- The local range server skips reverse-DNS lookup when it binds loopback, so it
  starts at once on hosts where resolving 127.0.0.1 is slow.
- The sandbox image ships a general 4000-path web and API wordlist, our own
  multi-language Opengrep rules for the main bug types, a bounded second Nuclei
  command over useful template groups from the full offline set, and a generic
  SQLMap example.
- Sandbox image version 6 carries those resources. The build downloads a pinned
  templates archive instead of calling the rate-limited update endpoint. CI
  builds the real sandbox image when its files change and weekly, runs the
  Docker sandbox tests on it and runs each of the ten example commands against a
  local server.
- The map stage tells the agent to read API docs, crawl pages and read in-scope
  scripts first. Recorded surface fills empty or guessed assets and entry points.
  Map and pick gates warn when no request to the target is recorded yet. Before
  the report, when most of the request or time budget is left, a warning lists
  skipped endpoints and refused requests with one next idea each; an honest
  early stop stays possible.
- Retest accepts `outcome: not_run` with a `reason` and no `poc_passed` or
  `property_passed` answers, shows it as not run in the report, and after the
  report stage Kaiken tells the agent it can close honestly when there is no fix
  to retest.
- Hypothesis targets are checked when set: `GET /path on http://host:port` and
  other normal forms are accepted, while two routes in one target are refused
  with guidance. `record_finding` accepts an existing hypothesis together with
  lead fields and updates that finding.
- Sandbox image version 5 makes the ten toolbox commands work in the real
  container: nmap runs as a plain connect-scan wrapper without file capabilities
  under `no-new-privileges`, the default nuclei command scans a small bundled
  offline template set in `/opt/kaiken/nuclei-templates`, gitleaks runs verbose
  so findings are readable, the SQLMap example sends the range's `X-User` header
  and tests the parameter, and osv-scanner uses a seeded offline PyPI database.
  The summary helper handles silent ffuf hits, SQLMap results and network errors
  without presenting a failed database lookup as a clean result.
- The sandbox recreates its container when the `shell-network` approval or the
  scope's reachable endpoints change, so approving after an earlier offline
  sandbox command takes effect on the next command, and revoking removes the
  relay at once.
- Gate approval blockers and `kaiken next` examples use the usable command form
  and include `--path` for the project, so copy-paste works from another folder.
- Copilot no longer counts a legacy `.mcp.json` entry without `type: "stdio"` as
  configured; installing Copilot upgrades the shared entry for both hosts.
- When the proof gate refuses a high or critical finding, `prove` says that the
  proof is not accepted yet and shows the blocker. The equal-answer refusal now
  explains the right roles for an access bug: give the owner's request role
  `normal` and use a request without login as the `control`.
- Reports print each proven finding once; the main finding's steps, evidence,
  impact, fix and verification are no longer repeated above the findings.
- Surface sweeps skip leading adverbs and subject phrases such as `This endpoint`
  before judging a summary's verb, so ordinary read endpoints stay in coverage.
- Docs no longer say that nothing was adapted from other projects. The files and
  the skill pack that were are listed in `THIRD_PARTY_NOTICES.md`.
- Saving a case on Windows no longer fails when another process has the file open.
  Under load 6% of writes were lost and some reads reported a broken case file.
- Replay, diff and history no longer return a request from another case with the
  same request id.
- Traffic and run records that contain a Unicode line separator are readable, and
  a process killed during a write no longer breaks the record after it.
- A case with many leads no longer makes a huge first message. A test case with
  thousands of leads sent over one million characters.
- Subagents can use the shared browser. Playwright only works on the thread that
  started it, so every browser call from a subagent failed before.
- A page script that never returns no longer hangs the run.
- Reports and exports share one finding model: every proven finding needs steps,
  fix and verification, every proven finding is scanned for secrets, fixed
  findings are marked fixed, CSV cells that look like formulas are quoted, and
  finding lists use the same worst-first order and effective severity with
  reason.
- Surface sweeps only mark a valid 2xx answer as tested; refused, missing,
  fallback, error and failed answers are split into `reached` and failure
  states. A sensitive-looking hit is checked against a random-path control, and
  a matching answer does not count as coverage.
- When the request budget is spent, all remaining endpoints can be marked
  `not_reached` in one call, and the report and coverage show the count and
  reason. Large specs are capped with the dropped count shown, and sitemap
  parsing no longer uses a backtracking expression.
- Long runs bound each request by one deadline, stop event streams early, and
  trim old tool results first so turns and the refreshed case brief survive.
  Repeated identical calls return the old answer with a note, and no progress on
  a route tells the agent to switch. Pacing waits on HTTP 429, halves the rate,
  recovers slowly and stops after two refused credentialed logins.
- `kaiken run --resume` restores the request interval, records the auth header
  names it used (values are never saved) and refuses until the same
  `--header-env` logins are supplied. Finishing a run edits only
  `usage.turns` under the case lock and stops helpers first.
- Scan and run exit codes and artifacts distinguish preflight failures, budget
  stops, timeouts, resume, closed cases and completed reports.

### Changed

- The repository moved to `GotiqLab/kaiken`. Old links and install commands redirect.
- MCP now has 54 tools. The own loop has 50 tools, or 55 with the five subagent
  tools.
- MCP instructions are shorter, and the server closes its browser, sandbox
  container and callback listener at shutdown or case switch.
- Tools that need other hosts, such as `subfinder`, `whois` and `pip`, only work
  in the sandbox with `--open-egress`.
- Popups are reported with their URL and not opened.
- README, architecture, stages, scan runbook, plan and the bundled skill describe
  the locked scope, grounded proof checks, surface skip counts and report
  labels.
- CLI usage and argument errors return exit code 64 instead of 2, so they cannot
  be confused with a proven finding at or above `--fail-on` (2). The README,
  runbook, bundled skill and `--help` document the old and new codes. Exit code 0
  for a scan means the scan completed with a recorded report or a case closed
  with a reason and at least one answered request; an unfinished scan stays 3.
- `kaiken runs` prints a multiline task on one line. `init`, `setup` and `install`
  refuse a `--path` folder that does not exist instead of creating it. Case edit
  commands refuse to run without a case and leave no `.kaiken/` lock behind.
  `doctor --path` on a missing folder fails and names it. `install` checks host
  configs before creating a case, so a broken config leaves no half-made project.
- A second practice range on the same port errors clearly instead of sharing the
  port silently on Windows.
- README quick start commands were verified in a temporary project with a
  scripted provider, the README benchmark now keeps the two 0.00 recall rows,
  and docs state current counts, exit codes, fixed field references, SARIF
  limits and CI jobs honestly. Added `CODE_OF_CONDUCT.md`, `CODEOWNERS` and
  `.github/dependabot.yml`. The weekly sandbox-image workflow builds with
  `kaiken sandbox build` against a pinned base digest and runs all ten tool
  examples; the test suite runs on Linux, Windows and macOS. Fixed stale pack
  counts, old model example names, scanner wording and the security report
  channel.

## 0.7.0 (alpha) - first public release

First public release of Gotiq, published as v0.7.0 Alpha. It adds selectable
testing approaches and the complete skill library from the agent methodology
review. Earlier GitHub pre-releases were withdrawn before this release. Remaining
production-readiness work is tracked in GitHub issue #8.

### Added

- `--approach` on `gotiq scan` and `gotiq run`: `tool` is faster and tool-first,
  `chain` is model-led prompt chaining with `exploit-chaining` and bug-class
  packs, and `hybrid` (default) combines both. Every approach keeps the same
  scope, budget, approval, logging, coverage and proof rules. Runs record their
  approach in `run.json` and the `run_started` event.
- Fifteen built-in skill packs (44 total): `cloud-providers`,
  `kubernetes-and-containers`, `framework-deep-dives`, `identity-platforms`,
  `observability-and-desktop`, `browser-security`, `recon-tooling`,
  `tooling-code-and-browser`, `supply-chain-and-ci`, `web-edge-cases`,
  `source-audit-playbook`, `exploit-chaining`, `planner-executor-discipline`,
  `fix-verification` and `scan-strategies`. They cover the methods reviewed in
  Strix, Shannon and PentestGPT as original Gotiq notes; no competitor text is
  copied. `docs/SKILL_COVERAGE.md` maps the sources to the packs.
- Tests for approach planning, validation, prompts, run metadata and CLI flow,
  plus skill coverage checks.

### Changed

- Prompt and docs updated for 44 skill packs and the new approach flag.
- Version bumped to 0.7.0. Test suite grown to 559 tests.

## 0.6.1

- The VAmPI `user-enumeration` oracle no longer matches "enumerate account-owned
  records" in a `/books/v1` finding. In the v0.6.0 run the book finding matched
  the user-enumeration pattern and took the one-to-one match slot from the real
  `/users/v1` directory finding; the user directory was then counted as a false
  positive. The pattern now rejects a hyphen or word character after
  "account"/"accounts"/"emails", and a regression test covers the exact v0.6.0
  wording plus the correct match on `/users/v1` and `/users/v1/_debug`.
- Version bumped to 0.6.1. Test suite grown to 556 tests.

## 0.6.0

Faster, token-efficient endpoint triage and a wider expert skill library.

### Added

- `surface_sweep` own-loop tool and MCP `gotiq_surface_sweep`: probe untested
  read-only API endpoints in one logged batch (up to 25 per call) using a benign
  literal for templated `{param}` values and the same scope, deny, budget,
  approval, pacing, redaction and surface-tracking rules as `http_request`. Each
  returns one compact line per endpoint with request id, status, size, content
  type, record count and sensitive field names, never field values. Full bodies
  stay in the traffic log for `http_replay`.
- Fifteen built-in skill packs (29 total): `expert-methodology`,
  `recon-and-attack-surface`, `graphql-and-websockets`, `oauth-sso-saml`,
  `cache-host-header-redirect`, `ssti-and-deserialization`, `cloud-and-secrets`,
  `http-request-smuggling`, `session-mfa-ato`, `llm-and-ai-apps`,
  `nosql-injection`, `mass-assignment`, `prototype-pollution`,
  `subdomain-takeover` and `frameworks-and-source-review`. The
  `api-surface-testing` pack now covers `surface_sweep`.
- Scan and loop guidance now tells the model to load only the matching skill
  packs before probing, sweep the endpoint ledger in one call, replay only
  suspect bodies, and file a separate proven hypothesis for every tested
  endpoint that exposes credentials, user account data or private records.

### Fixed

- The VAmPI `user-enumeration` oracle regex no longer matches a `/books/v1`
  book-inventory finding that mentions "enumerate users' book titles".
  Regression tests cover the wrong match and a real `/users/v1` enumeration
  finding.
- Provider API keys are stripped of surrounding whitespace at construction, and
  an invalid header `ValueError` is sanitized so an API key cannot be echoed in
  CLI or harness error output.

### Changed

- MCP server exposes 29 tools (was 28). Own loop has 32 tools (35 with the three
  subagent tools); read-only subagent belt stays at 15 tools. Gates stay at 27.
- Methodology review of public pentest agents (Strix, PentestGPT, Shannon,
  ARTEMIS, ARTEX) shaped original notes and prompts: load-on-demand skill packs,
  expert planning loop, closure states and severity calibration, evidence-bound
  findings, compact batch endpoint triage and source-aware review. No competitor
  code or text was copied.
- Prompt, gate message, README, AGENTS.md, CONTRIBUTING.md, PLAN.md, STAGES.md,
  ARCHITECTURE.md, VISION.md, BENCHMARK.md and bundled skill updated for the
  new tool, skill packs and counts.
- Version bumped to 0.6.0. Test suite grown to 555 tests.

## 0.5.1

Host-agent parity for HTTP traffic and API surface coverage.

### Added

- MCP `gotiq_http_request`, `gotiq_http_replay`, `gotiq_http_history` and
  `gotiq_http_diff`: a host agent can route target HTTP through the same
  scope, deny, budget, approval, redaction, traffic-log and surface-tracking
  engine as the own loop. Requests get `REQ-n` ids. Write methods, method
  override headers and bodies still need `http-write` approval; active or write
  hypotheses still need a recorded approval.
- MCP `gotiq_surface_import(document_url, text)`: record read-only endpoints
  from OpenAPI 3 or Swagger 2 JSON, `robots.txt` or sitemap XML text that a
  host agent fetched with its own tools. Same origin check, scope and deny
  filter, auto-skip rules, caps and dedupe as `http_request` tracking.
- MCP `gotiq_surface_test(endpoint_id, reference)`: mark an endpoint tested from
  a host agent's own request with a short one-line reference (secret-checked,
  capped at 300 chars, stored as `test_reference`). It can upgrade an untested
  or auto-skipped endpoint; marking an already tested endpoint is refused.
- CLI `gotiq surface --skip ENDPOINT_ID --reason "..."`: skip an untested
  endpoint from the terminal. With `--json` it prints the updated summary.
  `gotiq surface` also shows `reference=` for manually tested endpoints.

### Changed

- MCP server exposes 28 tools (was 22). Own-loop and subagent tool counts are
  unchanged.
- Version bumped to 0.5.1. MCP instructions and the bundled skill now tell host
  agents to use `gotiq_http_request` for target traffic and the surface tools
  when they must use their own HTTP client.
- README, AGENTS.md, CONTRIBUTING.md, PLAN.md, STAGES.md, ARCHITECTURE.md,
  VISION.md and the bundled skill file updated for the new tools, counts and
  limits.
- Test suite grown to 549 tests.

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
