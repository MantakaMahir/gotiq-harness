# Stages, fields and examples

One case is one JSON file under `.kaiken/cases/`. Tools and commands edit it
through `Harness`; the gates decide when the case can move on.

## Stage reference

| # | Stage id | Required for | Gates and what satisfies them |
|---|---|---|---|
| 1 | `scope` | engineer, bounty | `scope.authorization` has text; `scope.allow` has at least one text item; `scope.budget` has a positive `max_requests`, `max_minutes` or `max_usd`; `scope.rules` has at least one text rule. |
| 2 | `map` | engineer, bounty | Read the app first: API docs, crawl and in-scope scripts. `map.assets`, `map.entrypoints`, `map.trust_boundaries` each have at least one item; recorded surface fills assets and entry points when empty or guessed (`surface unknown`). `map.recorded_request` warns when the map is finished with no recorded request. `map.summary` is recommended but not gated. |
| 3 | `pick` | engineer, bounty | At least one hypothesis (`pick.hypotheses`). Every hypothesis has `title`, `bug_class`, `target`, `why`, `impact`, `test_plan`, `risk` (`read_only`, `active` or `write`) and a valid status (`pick.complete`). `target` names one route as `METHOD /path`, `METHOD /path on http://host:port`, a URL or bare path, or a source file; two routes in one target are refused with guidance. Every non-dropped hypothesis with risk `active` or `write` has an approval whose `scope` is its id, e.g. `H-1`, with a fingerprint of the current hypothesis fields (`pick.approval`). `pick.recorded_request` warns when no request to the target is recorded yet. |
| 4 | `prove` | engineer, bounty | At least one hypothesis is `proven` (`prove.proven`). Every proven hypothesis has a proof sentence and `evidence_ids` that exist (`prove.evidence`), each linked evidence item has a summary (`prove.evidence_summary`), proven active or write tests have a current approval (`prove.approval`). High and critical findings also need recorded attack and control requests that got answers, fit the target, differ as requests and have different answers (`prove.evidence`). Changed-data findings need recorded 2xx reads of the affected record before and after the write, each naming the test account that sent it, showing a changed record with no other write in between; without that clean proof the finding stays `unconfirmed` and cannot be high or critical (`prove.evidence`). High and critical findings also need a fresh second check that repeats the finding, unless code decided the result: `kaiken verify H-1 --model MODEL`, or `kaiken_verify` over MCP (`prove.verify`). Open or unconfirmed leads give a warning (`prove.open_leads`). |
| 5 | `report` | engineer, bounty | `report` has `title`, a valid `severity` (`critical`, `high`, `medium`, `low`, `info`), `summary`, `steps` (non-empty list), `impact`, `fix`, `verification` (`report.fields`) and no secret patterns in its text or cited evidence; `hypothesis_id` points to a proven hypothesis (`report.hypothesis`); `evidence_ids` is non-empty, every id exists, every item has `redacted: true`, belongs to the reported hypothesis and matches that hypothesis's evidence list (`report.evidence`); `private` is true (`report.private`); every read-only endpoint in the API surface ledger is `tested`, or `skipped` or `not_reached` with a reason (`report.surface`); high and critical findings still have a second check that matches the finding (`report.verify`). The text of every other proven finding and its redacted evidence is scanned for secrets too. A `high` or `critical` finding without a `severity_reason`, or a report severity that differs from its hypothesis, gives a warning (`report.severity`). When most of the request or time budget is left, `report.unused_budget` warns and lists skipped endpoints and refused requests with one next idea each; an honest early stop stays possible and the warning never blocks. |
| 6 | `fix` | engineer (optional for bounty) | `fix.proposal` and `fix.owner` are text (`fix.proposal`). If `fix.applied` is true (strict boolean), an approval with `scope: "fix"` exists (`fix.approval`). |
| 7 | `retest` | engineer (optional for bounty) | `retest.security_property`, `retest.revision`, valid `outcome`, boolean `poc_passed`, boolean `property_passed`, and `evidence_ids` that exist and include fresh retest evidence, not only the report evidence (`retest.fields`); the outcome matches the booleans (`retest.consistency`); a contradiction warns (`retest.weak_property`). With no fix to retest, `outcome: not_run` needs a `reason` and no `poc_passed` or `property_passed` answers; the report shows outcome "not run" and the reason. |
| 8 | `retro` | engineer, bounty | `retro.learned` has text (`retro.learned`). `retro.pattern` is a warning when missing (`retro.pattern`). Passing the gate and running `advance` closes the case. An engineer case whose retest was not skipped closes only when `retest.outcome` is `not_reproduced`; otherwise use `kaiken close --reason "..."`. |

`advance` re-checks every earlier stage gate before moving on. A case that was
advanced and then edited so an earlier gate fails will not move further.

To finish early with an honest negative result, record why every lead was
resolved (`not_reproduced`, `inconclusive` or `dropped`), then run
`kaiken close --reason "..."`. Closing does not need a passing gate.

Bounty cases can skip `fix` and `retest` only:
`kaiken advance --skip "bug bounty report, no patch access"`.

## Case fields

### Scope

| Field | Type | Notes |
|---|---|---|
| `scope.authorization` | text | Written permission, or "self-owned lab". |
| `scope.allow` | list of text | Full `http(s)` URLs in scope, or existing local repo paths for source-only work. An entry that cannot match an HTTP request (a bare host such as `example.com`, `host:port`, or `/api/*`) is refused when set with the form to write instead. A trailing `/*` is read as the path prefix before it (`http://host:port/*` is the whole origin, `http://host:port/api/*` stays inside `/api`); any other wildcard is refused and nothing is widened by guessing. `http_request` matches scheme, host, port and path prefix. |
| `scope.deny` | list of text | Out of scope. Enforced by `http_request` and the browser: full URLs (origin and path prefix), path prefixes such as `/api/admin`, `host/path`, `host:port/path`, `[::1]/path`, single-label hosts, a trailing `/*`, `host`, and wildcard hosts such as `*.example.test/internal`. Deny matching ignores letter case and matrix path parameters (`;...`). Entries that look like a URL, path or host but cannot be parsed are refused; free text with spaces (for example a repo folder) is note only and shown as such. |
| `scope.budget` | object | `max_requests` (enforced by `http_request`), `max_minutes` (enforced from the first request), `max_usd` (cost cap for the own loop when `--max-cost` is not set; it needs known model prices). |
| `scope.rules` | list of text | Rules of engagement. |
| `scope.roe` | object | Optional rules that Kaiken enforces: `hours` (test windows with `start`, `end`, `days` and `utc_offset`), `max_requests_per_minute`, and `forbidden` (technique names or words, such as `sqlmap` or `dos`). |
| `scope.marker` | true, false or object | Optional header that names the test on every request. Off by default. Use `true` or `{"enabled": true, "header": "X-Kaiken-Client"}`. |
| `scope.identities` | list | Optional named users and how each one logs in. It holds the names of environment variables, never a password. See [ARCHITECTURE.md](ARCHITECTURE.md). |
| `scope.authorized_by` | text | Who gave the permission. `kaiken scan` fills it from `--authorized-by`. |

### Map

| Field | Type | Notes |
|---|---|---|
| `map.summary` | text | Short description of how the system works. |
| `map.assets` | list | Apps, APIs, repos, agents, data stores. |
| `map.entrypoints` | list | Reachable entry points. |
| `map.trust_boundaries` | list | Where data or control crosses a trust level. |
| `map.threat_model` | object | Optional. `attacker` says who could attack and `critical` says what matters most. Both are text, up to 4,000 characters each. |

### Hypothesis item

Added with `kaiken hypothesis add` (CLI) or `kaiken_add_hypothesis` (MCP). Kaiken
assigns `id` (`H-1`, `H-2`, ...) and starts `status` as `open`.

| Field | Type | Notes |
|---|---|---|
| `title` | text | Short claim, e.g. "Any user can read any invoice". |
| `bug_class` | text | e.g. broken access control, injection, business logic. |
| `target` | text | One route or asset: `GET /path`, `GET /path on http://host:port`, `http://host/path`, `/path`, or a source file such as `src/app.py`. Two routes in one target are refused with guidance. |
| `why` | text | Reason to believe it is plausible. |
| `impact` | text | Realistic impact if true. |
| `test_plan` | text | The smallest safe test and what would prove it. |
| `risk` | `read_only`, `active`, `write` | Active and write tests need approval. |
| `status` | `open`, `proven`, `unconfirmed`, `not_reproduced`, `inconclusive`, `dropped` | Set by `prove` or `resolve`. A changed-data proof without clean before and after reads stays `unconfirmed`; `resolve --status unconfirmed` moves a doubtful proven finding back. |
| `proof` | text | Set by `prove`: one sentence that states what was shown. |
| `evidence_ids` | list of ids | Set by `prove`; every id must exist. |
| `severity` | enum | Optional rating from `hypothesis add` or `prove`: `critical`, `high`, `medium`, `low`, `info`. |
| `severity_reason` | text | Set by `prove`: why a `high` or `critical` finding is not one level lower. |
| `steps` | list of text | Optional steps to reproduce set by `prove`. |
| `fix` | text | Optional fix set by `prove`. |
| `verification` | text | Optional verification set by `prove`. |
| `cwe` | text | Optional CWE id such as `CWE-79`; pattern validated, never inferred. |
| `cvss` | text | Optional CVSS v3.1 base vector; score and rating are computed by code. |
| `file` | text | Optional real source file path, for example `src/app.py`; never invented. |
| `line` | integer | Optional positive line number for `file`; needs `file`. |

### Evidence item

Added with `kaiken evidence add` (CLI) or `kaiken_add_evidence` (MCP). Kaiken
assigns `id` (`E-1`, ...) and starts `redacted` as `false`.

| Field | Type | Notes |
|---|---|---|
| `kind` | text | `request`, `response`, `code`, `log` or `other`. |
| `summary` | text | What the evidence shows, without secrets. |
| `reference` | text | `file:line`, URL, path or request line. Any `REQ-n` token named here must exist in this case's traffic log. |
| `hypothesis_id` | text | Optional link. The evidence id is appended to the hypothesis automatically. |
| `redacted` | boolean | Set true only after secrets are removed. Report gate requires it and scans summaries and references for secret patterns. Mark an existing item with `kaiken set evidence.E-1.redacted true`. No other evidence field can be edited in place. |
| `request_id` | text | Optional recorded request (`REQ-1`, ...) this item cites. Unknown IDs are refused. Only the harness sets the resulting `recorded` flag and `exchange` snapshot; neither can be set with `kaiken set`. |
| `role` | enum | Role of the cited request: `normal` (default when a request id is given), `attack`, `control` or `repeat`. A role without a request id is refused. |
| `account` | text | Test account that sent the cited request, for example `alice`. Needs a request id. When `scope.identities` has users it must be one of them (or `operator`, `none`, `custom`) and match the named user in the traffic log. Changed-data proofs require it on the attack, control, before and after reads. |
| `recorded` | boolean | Read-only. `true` only when a known recorded request was cited; typed evidence is `false`. |
| `exchange` | object | Read-only redacted request and response snapshot attached to recorded evidence. |
| `stage` | text | Stage the item was added in, used to decide retest freshness. |

Evidence added without a `request_id` is typed text. Every export labels it
`agent statement, not verified by Kaiken`, and old case files load with
`recorded: false`. High and critical findings need a recorded `attack` request
and a recorded `control` request from different request IDs. Both requests must
have a recorded answer, fit the target of the finding, differ as requests
(comparing method, URL, body and headers, including the keyed hash stored for
redacted identity headers), and have different answers (status, body or
`Location`); otherwise `prove.evidence` refuses the proof. Recorded evidence is
labelled `recorded by Kaiken, conclusion by the agent` in reports and exports
unless code decided the result. A coding agent that uses its own HTTP client can
still add typed evidence, but it stays labelled and cannot satisfy that
high/critical requirement; send those requests through the Kaiken HTTP tools so
they are logged and can be cited.

A finding about changed data (a recorded write request, or a claim that data was
changed) needs a recorded 2xx read of the affected record before the attack
request and another after it, both cited as evidence with the `account` that
sent them. The before and after answers must differ, the attack, control and
read evidence must name their accounts, and no other recorded write to that
record may fall between the two reads. Without this clean proof `prove` marks the
finding `unconfirmed`, not `proven`, so it cannot be reported or rated high or
critical. Add the missing reads and prove again, or move a doubtful proven
finding back with `kaiken resolve H-1 --status unconfirmed --note "WHY"`.

### Report object

Set as a whole with `kaiken set report '<json>'`. The given fields change, the
others stay, and `{}` clears the report. `private` stays `true` until
the owner approves disclosure.

```json
{
  "title": "Any user can read another user's invoice",
  "severity": "high",
  "summary": "The invoice endpoint loads rows by id without checking the owner.",
  "steps": [
    "Sign in as user A.",
    "Request GET /invoices/2.",
    "Observe user B's invoice."
  ],
  "impact": "A customer can read another customer's invoice and address.",
  "fix": "Load the invoice through a query scoped to the session's user id.",
  "verification": "Repeat the request as user A and expect 404.",
  "hypothesis_id": "H-1",
  "evidence_ids": ["E-1"],
  "private": true
}
```

Optional report fields: `root_cause` (text), `coverage` (list of what was and
was not tested), `cwe` (a CWE id such as `CWE-79`), `cvss` (a CVSS v3.1 base
vector such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), `file` (a real
source path such as `src/app.py`) and `line` (a positive whole number inside that
file; needs `file`). Kaiken validates `cwe` against the `CWE-<positive number>`
pattern and never invents a mapping when it is absent. It parses `cvss` base
metrics itself and computes the base score and rating (`cvss_score`,
`cvss_rating`); malformed vectors and agent-supplied `cvss_score` or `cvss_rating`
fields are refused. On every edit and at the report gate (when the project root is
known), Kaiken checks that `file` exists inside the project and that `line` is
inside it, and refuses missing files, skipped or secret files, binary files and
out-of-range lines instead of inventing a location. Findings never pair the file
of one record with the line of another. The same optional `cwe`, `cvss`, `file`
and `line` fields can be stored on a hypothesis through `hypothesis add`,
`prove`, `record_finding`, or the matching MCP and own-loop tools; report fields
win for the reported finding.

`severity` must be one of `critical`, `high`, `medium`, `low`, `info`. Report
text and cited evidence are scanned for common secret patterns (private keys,
cloud keys, tokens, JWTs). A report rendered before the report gate passes is a
draft: it carries a prominent DRAFT banner, withholds unredacted evidence
summaries and references, and lists every proven finding worst first, both the
reported hypothesis and every additional proven finding. The report is rated by
its worst proven finding; every proven finding appears worst first with its own
effective severity (the higher of its own rating and the report rating for the
reported hypothesis) and its `severity_reason`. Every proven finding also needs
`steps`, `fix` and `verification`, either on the report for the reported
hypothesis or on the hypothesis itself for additional findings. A report is
recorded only when every gate through the report stage passes (scope, map, pick,
prove and report; skipped optional stages are honoured).

The Markdown, HTML and JSON header shows the target URL or name (not only the
case title), created and updated dates, authorisation text, who authorised it
(`scope.authorized_by`, recorded by `kaiken scan` and shown as `Authorised by`),
Kaiken version and a plain state: `draft`, `complete`, `closed` or `fixed and
verified` (`fixed and verified` only when every proven finding is fixed). Raw
stage and status wording is secondary and shown for drafts only.

Markdown and HTML reports always include a `Proof strength and limits` block. It
states each finding's proof strength (`recorded by Kaiken, conclusion by code`,
`recorded by Kaiken, conclusion by the agent`, or `agent statement, not verified
by Kaiken`) and whether recorded attack and control requests are linked for
traffic comparison. Its `What was not tested` list carries coverage notes and
API surface ledger counts, skipped, not reached and reached-but-not-tested
endpoints. JSON exports carry the same data in `proof_strength` and `not_tested`.
Markdown and HTML escape target-derived text in titles, summaries, steps and
evidence snippets so target text cannot change the page. Preserved secret
placeholders are escaped so they cannot become Markdown links, block text cannot
start a setext heading or code fence, and C0 control and bidi characters are
removed in both Markdown and HTML.

### Fix object

```json
{"proposal": "Scope the invoice query to the session user.", "owner": "billing team", "applied": false, "link": ""}
```

`applied` must be a JSON boolean. `applied: true` requires an approval with
`scope: "fix"`.

### Retest object

```json
{
  "security_property": "A session can read only its own invoices.",
  "revision": "abc1234",
  "outcome": "not_reproduced",
  "poc_passed": false,
  "property_passed": true,
  "evidence_ids": ["E-3"],
  "notes": "Old request now returns 404. A second session still reads only its own row."
}
```

`evidence_ids` must include at least one record added during the retest stage or
later (for example the response after the fix), not only the evidence cited in
the report and not a note recorded earlier in the report stage. Evidence added
after the report stage is exempt from the report evidence completeness check, so
a correct retest cannot lock the case. With `outcome: not_run`, give a `reason`
and leave out `poc_passed` and `property_passed`; the report shows the outcome as
not run and prints the reason. After the report stage Kaiken tells the agent it
can close honestly with `kaiken close --reason "..."` when there is no fix to retest.
Only a retest that Kaiken ran (`kaiken retest` or `kaiken_retest`) for the reported
finding marks it `fixed` in reports and exports. An outcome you type yourself is
shown as `stated by the tester, not run by Kaiken`.

| `outcome` | `poc_passed` | `property_passed` | Meaning |
|---|---|---|---|
| `not_reproduced` | `false` | `true` | Old PoC fails and the security property holds. Lets an engineer case close. Reports say `fixed` only when Kaiken ran the retest. |
| `partly_reproduced` | `false` | `false` | Old PoC fails but another route or shape still breaks the property. `partially_reproduced` is accepted too. |
| `reproduced` | `true` | `false` (or `true`) | Old PoC still works. `true`/`true` adds a weak-property warning. |
| `inconclusive` | any | any | Not enough evidence to decide. |
| `unclear` | any | any | The Kaiken run could not decide, for example after a rate limit, a server error or an expired login. It always blocks the gate. Fix the cause and run the retest again. |
| `not_run` | omit | omit | No fix to retest. Needs `reason`; leave out `poc_passed` and `property_passed` (two true or false answers are refused). The report shows "not run" and the reason. |

### Retro object

```json
{"learned": "Ownership checks belong at the data fetch, not only in the route guard.", "pattern": "IDOR on account-scoped endpoints"}
```

### Approvals

A person records an approval with
`kaiken approve SCOPE --reason "..." --by "Name"`. The command shows what the
test does and the current scope, then asks the person to type the scope value
back. It refuses to run without an interactive terminal, and it records nothing
if the hypothesis or scope changed while they were reading. The approver's name
is required. Generic `set`/`add` cannot touch `approvals`.

Over MCP, `kaiken_approve` does not approve anything. It returns the command for
the user to run, and confirms once the approval is there. For a local lab,
`kaiken mcp --lab-approvals` lets the agent record approvals itself. Those are
stored as `method: lab`, and the report says no person verified them.

Each approval stores how it was given: `terminal`, `scan-flag`, `lab` or `api`.
The report lists them.

| Scope value | Covers |
|---|---|
| `H-1`, `H-2`, ... | An active or write test for that hypothesis. The approval stores a fingerprint of the hypothesis fields; editing any of them voids the approval. |
| `fix` | Applying a fix (`fix.applied: true`). |
| `http-write` | State-changing HTTP methods (POST, PUT, PATCH, DELETE), a method-override header (including underscore spellings), a `_method` query parameter, or a read-only request with a non-empty body through the own-loop `http_request` tool and the browser. Not needed for a change to an object this run created, at that object's exact URL. |
| `active-tests` | Scope-wide grant for any `active` hypothesis in this case. Recorded by `kaiken scan --allow-active`, or with `kaiken approve active-tests --reason "..." --by "Name"`. It does not cover `write` tests or `http-write`. |
| `write-tests` | Scope-wide grant for any `active` or `write` hypothesis in this case. Recorded by `kaiken scan --allow-write`, which also records `http-write`. Only the authorising person should request it. |
| `shell-network` | Network traffic from sandbox shell and Python commands to in-scope hosts. Kaiken checks host and port only, not the method or path. Each connection uses one request from the budget. Recorded by `kaiken scan --allow-shell-network`, or with `kaiken approve shell-network --reason "..." --by "Name"`. |

Per-hypothesis approvals are tied to the hypothesis fields. Scope-wide grants
have no hypothesis fingerprint because the person who authorised the scan
granted the risk class for the whole case. The own loop cannot add any approval.

### API surface ledger

The harness keeps `surface.endpoints` in the case. Entries get `EP-1`, `EP-2`,
... ids. Each endpoint has `method`, `path`, `url`, `template`, `source`,
`status` (`untested`, `tested`, `reached`, `skipped` or `not_reached`),
`request_ids` and `skip_reason`. HTTP-tracked entries also carry `status_class`
(`2xx`, `3xx`, `4xx`, `5xx` or `failed`), `http_status` and `identity`
(`operator`, `none`, `custom` or a named user). A host-agent-tested endpoint can
also carry `test_reference`; a sweep hit with sensitive fields can carry
`control_request_id` and `control_same`.

Endpoints are discovered when the own-loop `http_request` or `http_replay`, or
MCP `kaiken_http_request` or `kaiken_http_replay`, fetches an OpenAPI 3 or
Swagger 2 JSON document, a GraphQL introspection JSON or SDL schema,
`/robots.txt` or a sitemap XML document. MCP `kaiken_surface_import(document_url,
text)` runs the same parser on document text a host agent fetched with its own
tools. GraphQL queries are recorded as untested read-only candidates; mutations
and other write entries are kept as skipped with the `http-write approval`
reason and are never auto-probed. `crawl_site` (MCP `kaiken_crawl`), browser
page loads, `js_routes`, an imported HAR file and routes from `kaiken source` also
add entries. A write request that Kaiken recorded is added too. Other write methods
are kept as skipped. Paths outside the recorded scope or under a deny rule are
dropped.
Paths whose segments split (on `-`, `_` and capitals) or whose API
`operationId` contains a state-changing action word (for example `createdb`,
`logout`, `deleteUser`, `reset`) are skipped automatically with a reason. A
`summary` is judged by its leading verb only, so read descriptions such as
"List orders created by the user" are still probed. The surface summary reports
`auto_skipped`, the count skipped automatically as state-changing, and the
report, coverage and CLI show it. The cap is 300 tracked endpoints per case;
extra endpoints are counted and shown as not recorded in the tool result, report
and gate. YAML specs and specs whose servers point to another origin are refused
with a clear reason.

- Only a valid 2xx HTTP answer marks the endpoint `tested` with the request id
  (JSON when the spec's operation expects JSON). Refused (3xx/4xx), missing,
  rate-limited, HTML fallback, server-error (5xx) and failed answers mark it
  `reached` with its status class; `reached` still blocks the report gate. A
  tool or network failure is labelled as a failure, not as an app answer, and
  still gets a traffic log line. A later real test is not erased by a later
  failed request.
- `kaiken surface` prints the ledger; `kaiken surface --json` prints the summary;
  `kaiken surface --skip EP-1 --reason "..."` skips an untested endpoint from
  the terminal. MCP: `kaiken_surface`. Own loop: `kaiken_surface`.
- `kaiken_surface_skip(endpoint_id, reason)` records an honest reason for an
  endpoint that cannot be tested safely. Several ids can share one reason
  (`EP-4, EP-5`, up to 25); one bad id skips nothing. When the request budget is spent, one
  call with endpoint id `rest` (also `remaining`, `all` or `*`) marks every
  untested endpoint `not_reached`; the gate, report and coverage show the count
  and reason. The own loop, CLI, and MCP all expose it; `kaiken_surface_skip` is
  not in the read-only subagent belt.
- `js_routes` (own loop) and MCP `kaiken_js_routes` read a page's scripts and add
  the GET paths the code clearly sends to the site. Other paths, page routes and
  API hosts are listed as hints and are not tracked. They also read up to 5
  in-scope source maps and list custom request headers and masked key hints.
- `crawl_site` (MCP `kaiken_crawl`) crawls same-origin HTML pages through
  `_http_exchange`, one budget request per page, within `max_pages` and
  `max_depth`. It reports pages, query parameters, links and forms bounded;
  write forms say `found, needs approval` and are never submitted. Discovered
  endpoints join the ledger, with writes skipped for approval.
- `surface_sweep` (own loop) and MCP `kaiken_surface_sweep` probe untested
  read-only endpoints in one logged batch of up to 25 calls. Each endpoint runs
  through the same scope, deny, budget, approval, pacing and logging checks as
  `http_request`, accepts an `identity`, and uses a benign `1` for templated
  parameters. The result is one compact line per endpoint: request id, status,
  size, content type, record count and sensitive field names (never values),
  with `reached, not tested` marked where needed. When a tested 2xx hit reports
  sensitive fields, a shared helper requests a random sibling path with the same
  rules: if the status, content type and body match, the hit is marked worthless
  and the endpoint becomes `reached`. A path that only the crawler suggested is
  skipped with a recorded reason when it gives the same 404 as a random missing
  path. Replay a request id with `http_replay` to inspect a suspect body.
- MCP `kaiken_surface_test(endpoint_id, reference)` marks an endpoint tested
  with a short reference when a host agent used its own HTTP tool, for example
  `GET /users/v1/_debug -> 200, evidence E-3`. It can upgrade an untested or
  auto-skipped endpoint. It is a written attestation; use `kaiken_http_request`
  when the harness should record the request itself.
- MCP `kaiken_http_request`, `kaiken_http_replay`, `kaiken_http_body`,
  `kaiken_http_history`, `kaiken_http_diff`, `kaiken_http_batch`,
  `kaiken_websocket` and `kaiken_http_cookies` expose the scope-checked HTTP engine
  to host agents. Every rule in the own-loop `http_request` description applies
  to them too. `kaiken_http_replay` defaults to reusing the recorded identity and
  cookie jar, and `kaiken_http_body` reads or searches stored masked bodies
  without new traffic.
- The report gate (`report.surface`) blocks while any endpoint is untested or
  reached but not tested, and warns when endpoints were dropped by the cap.
- `kaiken_close` refuses for the same reason, so an agent cannot report "nothing
  found" with endpoints left. A person can still run `kaiken close`.
  `kaiken export --format coverage` and scan `coverage.json` include the counts.

## Worked example (CLI)

`kaiken next` prints one ready example command for each missing item at the current stage, and `kaiken set --help` lists the editable fields.

```bash
kaiken init --track engineer --mode guided --name "Shop API review"

# 1. scope
kaiken set scope.authorization "Self-owned staging copy of shop-api"
kaiken set scope.allow '["http://127.0.0.1:3000"]'
kaiken set scope.budget '{"max_requests": 40, "max_minutes": 30}'
kaiken set scope.rules '["read-only payloads only", "stop on any write or data change"]'
kaiken advance

# 2. map
kaiken set map.summary "Express shop API with session login and invoice routes."
kaiken set map.assets '["shop API", "invoices database"]'
kaiken set map.entrypoints '["POST /login", "GET /invoices/{id}", "GET /account"]'
kaiken set map.trust_boundaries '["browser to API", "API to database"]'
kaiken advance

# 3. pick
kaiken hypothesis add --title "Any user can read any invoice" --bug-class "broken access control" \
  --target "GET /invoices/{id}" --why "The handler loads by id without an owner check" \
  --impact "A customer can read another customer's invoice" \
  --test-plan "Create two users and request user B's invoice as user A" --risk read_only
kaiken advance

# 4. prove
# When the HTTP tool recorded the requests, cite them: --request-id REQ-1 --role attack
# (and a distinct REQ-2 with --role control for high or critical findings). Typed
# evidence without --request-id is labelled an agent statement in every export.
# Recorded evidence says "recorded by Kaiken, conclusion by the agent" unless code
# decided the result; high/critical also need fitting, different answers and a
# second check: kaiken verify H-1 --model MODEL
kaiken evidence add --kind request --summary "User A got user B's invoice 200" \
  --reference "GET /invoices/2" --hypothesis H-1
kaiken prove H-1 --proof "User A can read user B's invoice by changing the id." --evidence E-1 \
  --step "Sign in as user A." --step "Request /invoices/2." \
  --fix "Scope the query to the session user." --verification "Repeat and expect 404."
kaiken evidence add --kind response --summary "Invoice body preview checked, no secrets" \
  --reference "response 200 body" --hypothesis H-1
# Review for secrets first, then mark each item redacted:
kaiken set evidence.E-1.redacted true
kaiken set evidence.E-2.redacted true
kaiken advance

# 5. report (medium here; high and critical need recorded requests and a second check)
kaiken set report '{"title":"Any user can read any invoice","severity":"medium","summary":"The invoice endpoint loads rows by id without checking the owner.","steps":["Sign in as user A.","Request GET /invoices/2.","Observe user B invoice."],"impact":"A customer can read another customer invoice.","fix":"Scope the invoice query to the session user.","verification":"Repeat the request as user A and expect 404.","hypothesis_id":"H-1","evidence_ids":["E-1","E-2"],"private":true}'
kaiken advance

# 6. fix
kaiken set fix '{"proposal":"Scope the invoice query to the session user.","owner":"billing team","applied":false}'
kaiken advance

# 7. retest: record fresh evidence after the fix first
kaiken evidence add --kind response --summary "Repeat request as user A now returns 404" \
  --reference "GET /invoices/2 -> 404"
kaiken set evidence.E-3.redacted true
kaiken set retest '{"security_property":"A session can read only its own invoices.","revision":"abc1234","outcome":"not_reproduced","poc_passed":false,"property_passed":true,"evidence_ids":["E-3"]}'
kaiken advance

# 8. retro and close
kaiken set retro '{"learned":"Ownership checks belong at the data fetch.","pattern":"IDOR on account-scoped endpoints"}'
kaiken advance
kaiken export --out kaiken-report.md
kaiken export --out findings.sarif
```

Add `--path <project>` to any case command to work in another folder.
`kaiken mcp` takes the folder as an argument. Use `kaiken mode pro` to hide
coaching text. `kaiken export` infers Markdown (`.md`),
HTML (`.html`), JSON (`.json`), SARIF (`.sarif`), CSV (`.csv`) or coverage
(`.coverage`) from the file extension, or takes
`--format md|html|json|sarif|csv|coverage`. The coverage report needs
`--format coverage` with a `.json` file, because a `.json` file exports findings
by default, or a `.coverage` file. Unknown extensions such as `.pdf`, `.txt` and
`.exe` are refused with a clear message instead of writing Markdown under that
name. The HTML report is one self-contained file with A4 print CSS, no remote
assets or scripts, escaped target text, masked secrets, the header, the honest
block, evidence blocks and coverage limits, with findings worst first.

SARIF 2.1.0 uses fixed rule ids: the CWE id (`CWE-79`) when a finding records a
CWE, otherwise a deterministic sanitized `kaiken-` rule id from the bug class.
Rules carry `shortDescription`, `fullDescription`, `helpUri`, `help` and
`properties.tags`; when CVSS is known they also carry `properties.security-severity`
computed from the code-calculated base score. Results carry `partialFingerprints`.
A result has `physicalLocation` with `artifactLocation.uri` and `region.startLine`
only when a real `file` and `line` are recorded. Web findings without them use
`logicalLocations` and set `has_physical_location` false. GitHub code scanning
needs a physical location, so this SARIF is not for GitHub ingestion without
one; the run properties and rule help state that limit.

## Own-loop checks

The own loop calls the same operations as tools. These differences matter:

- `kaiken_set` and `kaiken_add` refuse `scope` and `approvals`. The loop cannot
  record approvals or widen scope. The user fills scope with the CLI or the host
  agent does it through MCP after asking. Over MCP, a session pinned to a case
  past the scope stage starts locked, a case made by `kaiken_new_case` starts
  with its copied scope locked, and the lock is stored in the case so a restart
  does not reopen it. Adding deny rules or rules stays allowed; a first case from
  `kaiken_init` can still set its scope.
- The loop has `kaiken_case` for a full read-only view, plus `read_file`,
  `search_files` and `http_request`. The HTTP tool requires the
  `scope.authorization` and `scope.rules` gates to pass, checks scope and deny
  rules on a normalized URL, enforces `max_requests` and `max_minutes`, requires
  an `http-write` approval for write-like calls (including method-override
  headers and bodies on read-only methods), checks `hypothesis_id` approval for
  active or write hypotheses (honouring scope-wide `active-tests` and
  `write-tests` grants), does not follow redirects, and logs traffic to
  `.kaiken/evidence/http.jsonl` including failures. Each entry gets an id like
  `REQ-1`; `http_history` lists traffic and `http_replay` repeats a request with
  changes under the same checks. One total deadline covers each request (the
  smaller of 20 seconds and the time left), event streams stop early and keep
  the partial body. The run pins its case id and puts scope, rules, budget, open
  leads, the skill index and the sandbox mode in the first message.
- `http_diff` compares two recorded requests. `oob_start`, `oob_new_url`,
  `oob_poll` and `oob_stop` run a local callback listener (loopback by default)
  for blind probes. Replies default to `200 text/plain ok`; `reply_status`,
  `reply_content_type`, `reply_body` and `reply_location` set a validated custom
  reply or redirect, and `oob_new_url` can override them for one token. A 3xx
  needs a `Location` and a `Location` alone defaults to 302. `kaiken_surface`
  shows the API surface ledger, `surface_sweep` probes the untested read-only
  endpoints in one compact logged batch, and `kaiken_surface_skip` skips one
  or several endpoints or marks all remaining `not_reached` when the budget is spent.
- `crawl_site` crawls same-origin pages through the HTTP rules and records
  read-only candidates while marking write forms found, needs approval.
  `traffic_checks` runs passive checks over recorded answers (CORS reflection,
  cookie flags, source maps, secret patterns, routes open without login,
  security headers and allowed methods). It sends nothing, spends no budget and
  marks nothing tested or proven; every line is `Lead, not proof` with request
  id and endpoint, and secret and cookie values are masked.
- `terminal` and `python_exec` use the Docker sandbox. The project mounts at
  `/workspace` read-only unless `--workspace-write` is passed. Shell and Python
  traffic needs the `shell-network` approval, counts against the request budget,
  and can only connect to hosts and ports in recorded scope unless
  `--open-egress` is passed (which also needs `--allow-shell-network` on a scan).
  `--no-sandbox` disables them.
- `browser` uses the optional Playwright extra. It blocks requests, redirects and
  sockets outside recorded scope, and writes without an `http-write` approval.
  While the run's own callback listener is active, only that loopback port is
  allowed under the same checks; other loopback ports stay blocked. Each action
  reports dialogs (dismissed by default, or accepted with `dialog="accept"`),
  console messages and page errors masked and labelled untrusted. Page-load
  requests are listed with static assets separated from API-like requests, and
  same-origin read-only API-like requests join the surface ledger as untested
  without spending the HTTP budget. The element list puts inputs, buttons,
  selects and textareas first and states how many elements were left out.
- `load_skill` loads one of the 56 built-in security packs. `kaiken skills list`
  shows them and `kaiken skills show NAME` prints one for host agents that do not
  have the own-loop tool.
- `spawn_agent`, `wait_agent` and `list_agents` run read-only helpers, and
  `stop_agent` and `message_agent` control them. A helper shares the pinned
  case and its own browser session, has a 24-tool read-only belt with no shell
  or Python tool, cannot edit the case, approve or start another helper, and
  returns a summary for the root agent to record.

## MCP toolbox checks

Over MCP the same toolbox is available through grouped tools:

- `kaiken_browser` uses the own-loop browser actions with the same scope,
  `http-write` approval, closed-case and time-budget checks, including the
  `dialog` choice and the masked event and page-load request reports. One
  browser per MCP session, closed at shutdown and rebuilt on case switch.
- `kaiken_oob` groups `start`, `new_url`, `poll` and `stop` for the callback
  listener, with optional `reply_status`, `reply_content_type`, `reply_body` and
  `reply_location` for custom replies or redirects. It stays on loopback unless
  a person starts `kaiken mcp` with `--oob-network`, and a non-loopback bind also
  needs `public_url`.
- `kaiken_http_request` and `kaiken_http_replay` accept `body_base64` and
  `cookie_jar`; replay reuses the recorded identity and jar unless overridden.
  `kaiken_http_body`, `kaiken_http_batch`, `kaiken_websocket` and
  `kaiken_http_cookies` expose stored body reads, concurrent batches (needs an
  `active-tests` or `write-tests` grant), WebSocket sessions and masked cookie
  jar management. `kaiken_crawl` and `kaiken_traffic_checks` expose the crawler
  and passive checks. `kaiken_surface_import` accepts GraphQL introspection JSON
  or SDL too, recording queries untested and mutations skipped for approval.
  `kaiken mcp --tls-cert PATH` forwards one PEM or DER certificate to the HTTPS
  tools and pins its SPKI hash in Chromium. `kaiken mcp` also takes
  `--header-env HEADER=ENV_VAR`, `--proxy URL` and `--min-interval-ms N` for
  operator headers, proxy routing and request pacing.
- `kaiken_sandbox` runs a shell command in the Docker sandbox at `/workspace`
  (command, session, timeout 1 to 600 seconds, relative workdir). The project
  mounts read-only, no host environment is passed, network is off until a person
  records `shell-network` and then recorded scope and budget apply through the
  shell network policy, and the container is removed at shutdown or case switch.
  Docker is required; the command never runs on the host instead.
- `kaiken_skill` is read-only: with no name it returns the "Which tool, when"
  guide and all 56 packs; with a name it returns that pack text.
- `kaiken_record_finding` records a lead, evidence, proof and report fields in
  one call with the same fields and gates as `record_finding`. Passing an
  existing `hypothesis_id` together with lead fields updates that finding
  instead of creating another. `kaiken_prove` and
  `kaiken_set` accept plain text list fields where the service supports them,
  such as `map.assets`, `map.trust_boundaries` and `report.steps`: one item per
  line. Scope lists still need a JSON list.
- A long gate warning is shown in full once, then by its first sentence while
  it is unchanged. `kaiken_check` always shows the full text, blockers are never
  shortened, and the full text comes back after a context trim.

## Autonomous scans

`kaiken scan` builds a fresh bounty/pro case from the command line and runs the
own loop on it:

```bash
kaiken scan --target https://staging.example.test --authorized-by "Your Name"
kaiken scan --target-list scope.txt --authorized-by "Your Name" --mode quick --fail-on high
kaiken scan --target https://staging.example.test --authorized-by "Your Name" --allow-active --deny https://staging.example.test/admin
```

- `--authorized-by` is required. The name goes to `scope.authorized_by` and to the
  scope-wide approvals. `--authorization` sets the permission text in
  `scope.authorization`. Without it, Kaiken writes a short text with the name.
- Modes: `quick` = 40 turns / 100 requests / 15 minutes; `standard` = 120 / 300
  / 60 (default); `deep` = 300 / 800 / 240. Override with `--max-turns`,
  `--max-requests`, `--max-minutes`.
- Approach: `--approach hybrid` (default), `--approach tool` for faster
  tool-first sweeps and probes, or `--approach chain` for model-led prompt
  chaining with the `exploit-chaining` and bug-class packs. `kaiken run` also
  accepts `--approach`. Safety and proof gates are the same in every approach.
- `--allow-active` records `active-tests`. `--allow-write` records `write-tests`
  and `http-write`.
- `--instruction` adds operator guidance. `--rules` adds rules of engagement.
- `--header-env HEADER=ENV_VAR` attaches auth headers without saving values;
  `--min-interval-ms N` spaces requests. Pacing waits on 429 `Retry-After`,
  halves the rate, recovers slowly and stops for 30 minutes after two refused
  credentialed logins on a login-like path.
- `--no-sandbox`, `--workspace-write`, `--open-egress`, `--allow-shell-network`,
  `--proxy` and `--no-agents` control the run.
- Before Docker is touched or a model turn is spent, the scan checks target
  spelling, the provider key and model, and that each HTTP target answers. Each
  failure says what to fix, and `--no-sandbox` does not skip these checks.
- After the scope stage, `kaiken set` or `kaiken add` on `scope.allow`,
  `scope.budget`, `scope.authorization`, `scope.roe` or `scope.marker`, or
  replacing `scope.deny` to remove a rule, needs an interactive terminal and a
  typed `CONFIRM`.
- Exit codes: `0` completed scan with no proven finding at or above `--fail-on`
  after a recorded report (or a case closed with a reason) with at least one
  answered request, `1` error (missing model or key, Docker unavailable or
  another setup error), `2` proven finding at or above `--fail-on`, `3`
  unfinished scan (target did not answer preflight, report gate not recorded,
  not closed with a reason, or no HTTP request got an answer), `64` usage or
  argument error (unknown option or bad value; earlier builds returned `2` for
  both a usage error and a finding), `130` stopped with Ctrl+C. An unfinished scan
  returns `3` even when it proved a finding. `--fail-on none` disables only the
  finding code. Case edit commands refuse to run without a case and leave no `.kaiken/`
  lock behind; `init`, `setup` and `install` refuse a `--path` folder that does
  not exist.
- A model that stops early gets one nudge turn listing what is still open;
  before stopping on a report the loop lists open leads, untested endpoints and
  unused budget. Scan artifacts land in `.kaiken/runs/<run-id>/artifacts/`:
  `report.md`, `findings.json`, `findings.sarif`, `coverage.json`.

Example tasks:

```bash
kaiken run "Review the scope I filled and stop if anything is missing"
kaiken run "Prove or resolve the open lead with read-only requests"
kaiken run "Fill the report for the proven hypothesis and advance"
kaiken run "Map the API and prove the strongest lead" --no-sandbox
```
