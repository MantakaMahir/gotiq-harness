# Live scan runbook

Last updated: 2026-12-24.

A short, repeatable runbook for one authorized live web-app scan with Kaiken.
Only test what you are authorized to test.

`$eng` is your private engagement folder outside this repo. Create it empty, for
example `./engagement`. Set `$provider` and `$model` to the provider and model
the client approved. Keep API keys in the environment for the terminal, never in
commands, files or chat. Never commit `.kaiken/`.

## 1. Safety first: sandbox egress

Sandbox commands can only connect to the hosts and ports in recorded scope.
Shell and Python traffic stays off until a person records the `shell-network`
approval, and each connection counts against the request budget. Everything
else is blocked, including DNS, package installs and downloads. Do not pass
`--open-egress` on a live scan: it removes that host limit and needs
`--allow-shell-network` as well.

Scoped egress checks the host and port, not the path, method or rate. A sandbox
command can still hit a denied path on an in-scope host, send a write, or send
requests faster than `--min-interval-ms`. For a first scan of a live target use
`--no-sandbox`. Then only the HTTP tool and the browser touch the site, and both
check full URLs and write approvals.

After a run, `network` in `run.json` lists the sandbox connections and the
browser requests that were blocked.

## 2. Preflight

Run before you touch the target:

```
uv run pytest
uv run pytest tests/test_e2e_scan.py -q
uv run kaiken doctor --path $eng
```

The browser tool needs Chromium once: `uv run playwright install chromium`.

Confirm any optional flag exists before you rely on it:

```
uv run kaiken scan --help
uv run kaiken run --help
```

A `doctor` warning about Docker or the browser does not block a `--no-sandbox`
scan. Fix only the failures it reports.

Before Docker is touched or a model turn is spent, `kaiken scan` checks target
spelling, the provider key and model, and sends one short GET to each HTTP target
to confirm it answers. Each failure says what to change. `--no-sandbox` does not
skip these checks.

For an authenticated scan, pass target auth headers from environment variables
with `--header-env HEADER=ENV_VAR` (repeatable). Resolve the value into the
environment just before the scan, for example:

```
export KAIKEN_AUTH="Bearer <token>"
uv run kaiken scan --target https://staging.example.test \
  --authorized-by "Your Name" --header-env "Authorization=KAIKEN_AUTH"
```

The header is attached only to in-scope requests; a denied or out-of-scope
request never receives it. The value never lands in the case file, scope, rules,
plan, events, traffic log, or stdout/stderr, and the agent is told only the
header name, never its value. Do not put the token on the command line itself.
`kaiken run` accepts the same flag and saves only the header names in `run.json`;
resuming requires supplying the same `--header-env` logins again.

## 3. Authorization and scope

Have all of this in writing before the first request:

- [ ] Exact target origins and path prefixes in scope.
- [ ] Out of scope: subdomains, third-party SSO, payment, CDN, other hosts.
- [ ] A dedicated test account only. No production admin.
- [ ] Time window with timezone.
- [ ] Allowed risk level and forbidden actions (no DoS, no brute force, no data
  changes, no social engineering).
- [ ] Emergency contact and stop condition.
- [ ] The AI provider is approved to process target data, or use a local model.

Put scope on the scan with these flags:

- `--target` origin, host or path. Repeatable.
- `--authorized-by` the person who authorized the scan and its scope.
- `--authorization` the authorization note, recorded in scope.
- `--deny` an out-of-scope path, host, wildcard host like
  `*.thirdparty.example`, or full URL.
- `--rules` an extra rule of engagement.

`scope.allow` matches scheme, host, port and an optional path prefix exactly.
There is no wildcard in `--target`. If both apex and `www` are authorized, list
both. Target the origin that answers without a redirect: the HTTP tool does not
follow redirects and the browser blocks out-of-scope redirects.

## 4. Read-only first

Do not pass `--allow-active` or `--allow-write` on the first scan. Earn trust
with a read-only pass even when active testing is authorized.

## 5. Pacing and budgets

- `--min-interval-ms` minimum milliseconds between HTTP requests (0 to 10000).
- `--max-requests` HTTP request budget.
- `--max-minutes` wall-clock budget.
- `--approach` testing style: `tool` for a faster tool-first pass with compact
  sweeps and probes, `chain` for model-led prompt chaining with the
  `exploit-chaining` pack, or `hybrid` (default) for both. Scope, approvals,
  logging and proof rules are identical in every approach.

Pacing reacts to the server: on HTTP 429 it waits as long as `Retry-After` asks,
halves the rate and recovers slowly after successful answers. After two refused
credentialed logins on a login-like path it stops further requests for 30 minutes
to protect the account. Each HTTP request has one total deadline, the smaller of
20 seconds and the time left in the case budget; event streams stop after a few
seconds and keep the partial body.

Pacing and the request budget apply to the HTTP tool, and each sandbox relay
connection uses one request from the same budget. Browser page loads are not
counted in the request budget. Keep the rules conservative.

## 6. First scan: quick, read-only, no sandbox

Replace the placeholders. Join into one command for your shell. The POSIX `\`
line continuation is shown; PowerShell uses a backtick.

```
uv run kaiken scan --path $eng \
  --target https://app.example.com \
  --authorized-by "Authorizer name" \
  --authorization "Signed authorization on file; scope sheet in the engagement folder." \
  --deny "/api/billing" \
  --rules "Read-only only. No writes or deletes. No brute force. Stop on repeated 5xx or slowdown." \
  --mode quick \
  --approach hybrid \
  --max-requests 80 \
  --max-minutes 10 \
  --min-interval-ms 750 \
  --no-sandbox \
  --fail-on high \
  --instruction "Test public login, registration and password reset first. Focus on auth and access control. Prove at most two findings. Record what you did not check." \
  --provider $provider --model $model
```

Keep the tool trace visible. Do not pass `--quiet`. Watch stderr. Remove any
flag that your `--help` check did not show.

## 7. Stop rules

Press Ctrl+C to stop. Stop if a tool reaches outside scope, the site returns
repeated 5xx or slows down, anything on the target changes, or the contact asks
you to stop.

Ctrl+C records the run as interrupted and keeps the case. On a keyboard
interrupt the scan does not write its artifact folder, so export the case
afterward:

```
uv run kaiken export --path $eng --out ./report-after-stop.md
```

## 8. Review before anyone else sees it

```
uv run kaiken runs    --path $eng
uv run kaiken status  --path $eng
uv run kaiken case    --path $eng
uv run kaiken surface --path $eng
```

- **DRAFT banner.** If `report.md` starts with a DRAFT banner, the report gate
  did not pass. Treat it as an internal working note. Do not send it.
- **Each finding.** Confirm the proof sentence, hypothesis, severity and linked
  evidence. A finding without a reproducible proof stays out of the report.
  Typed evidence is labelled `agent statement, not verified by Kaiken`; high and
  critical findings need a recorded attack request and a distinct recorded
  control request, both with answers, fitting the finding target, differing as
  requests and with different answers. Recorded evidence says `recorded by
  Kaiken, conclusion by the agent` unless code decided the result. Fixed findings
  export as fixed.
- **Redaction.** Evidence is unredacted until marked otherwise. The agent can mark
  evidence redacted, so check it yourself before you share. `http.jsonl` masks
  common secret headers, and secrets in bodies by field name and pattern. Tokens in
  unusual fields or custom headers, and personal data, can still be there. Share
  the reviewed report only, not the raw `.kaiken` folder. Every export masks
  secret matches and CSV cells that look like formulas are quoted.
- **Surface coverage.** `kaiken surface` and `coverage.json` list the endpoints
  found in API docs, GraphQL schemas, `robots.txt`, sitemaps, crawled pages and
  their forms, browser page loads, the site's JavaScript, HAR files, source routes
  and recorded writes. Untested and reached-but-not-tested endpoints block the report
  gate, and dropped endpoints are counted. The report and coverage also show how
  many were skipped automatically as state-changing; read those skip reasons.
  The scan sweeps them with `surface_sweep` (or
  `kaiken_surface_sweep` over MCP); replay a request id for any endpoint whose
  line shows sensitive field names, and confirm each finding has its own
  hypothesis and proof. When the request budget is spent, mark every remaining
  endpoint `not_reached` in one call: `kaiken surface --skip rest --reason
  "request budget spent"` (or `kaiken_surface_skip("rest", ...)`); the report and
  coverage show the count and reason. Read every skip reason and confirm it is
  honest; a tested endpoint is not automatically a safe one.
- **Coverage honesty.** Keep the "not checked" list from the report. Do not
  upgrade it to a clean bill of health.

## 9. Resume and export

Continue an interrupted run on the same case:

```
uv run kaiken run --path $eng --resume <run-id> --no-sandbox --max-turns 40 --provider $provider --model $model
```

`--resume` also accepts `last`. The prior interval is restored from `run.json`;
if the original run used `--header-env`, pass the same logins again or resume
refuses before the model starts. Then write the final report:

```
uv run kaiken export --path $eng --out ./report-final.md
```

## 10. Exit codes

- `0`: completed scan with no proven finding at or above `--fail-on`, after the
  report gate was recorded or the case was closed with a reason, and at least one
  HTTP request got an answer.
- `1`: error (missing model or provider key, Docker unavailable or another
  setup error).
- `2`: a proven finding reached `--fail-on`. It is not a crash.
- `3`: unfinished scan: the target did not answer preflight, the report gate
  was not recorded, the case was not closed with a reason, or no HTTP request
  got an answer from the target. An unfinished scan returns `3` even when it
  proved a finding, so read the findings too. `--fail-on none` disables only the
  finding code, not this one.
- `64`: usage or argument error such as an unknown option or bad value. Earlier
  builds returned `2` for usage errors too; do not treat `64` as a finding.
- `130`: you stopped the scan with Ctrl+C.
