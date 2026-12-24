# Gotiq benchmark

A small read-only evaluation of Gotiq against nearby autonomous security tools,
on isolated local labs with the same model for every LLM tool. The 0.4.0
numbers and the earlier multi-target run are kept as measured. Later Gotiq
reruns on the same VAmPI setup are listed separately below.

- Date: 2026-12-24 (+0600). Host: 2 vCPU aarch64 VPS, 8 GB RAM, shared with
  existing services. Model: `codex-pooler/gpt-6-luna` via a local pooler at
  `http://127.0.0.1:4000/v1`.
- No live target traffic: every target was a local lab with fake data.
- Raw artifacts: [`docs/benchmarks/v0.4.0/`](benchmarks/v0.4.0/) for the
  earlier multi-target run,
  [`docs/benchmarks/v0.4.0-level/`](benchmarks/v0.4.0-level/) for the
  controlled 0.4.0 VAmPI comparison,
  [`docs/benchmarks/v0.5.1-level/`](benchmarks/v0.5.1-level/) for the 0.5.1
  VAmPI run,
  [`docs/benchmarks/v0.6.0-level/`](benchmarks/v0.6.0-level/) for the 0.6.0
  VAmPI rerun, and
  [`docs/benchmarks/v0.6.1-level/`](benchmarks/v0.6.1-level/) for the 0.6.1
  rerun with the fixed oracle.

## Controlled VAmPI test (v0.6.1)

v0.6.1 ran once on the same lab, model, read-only proxy and 35-minute cap with
the default read-only prompt and the fixed oracle. Package behavior is the same
as v0.6.0 except the version string; the oracle fix lets the one-to-one match
score the real `/users/v1` directory finding instead of the book finding.

- **Score: 2/2.** Matched `debug-credentials` and `user-enumeration`. Reported 3
  findings: the two oracle findings plus the `/books/v1` book listing finding
  (unmatched by the oracle; a real VAmPI issue outside the two scored items).
  Proof rate 1.0 on the matched findings; severity match 0.5 because the debug
  credential leak was rated critical while the oracle lists high.
- Cost: 193 s, 47 turns, 47 tool calls, 12 requests, 0 blocked, 636,552 total
  tokens (634,032 prompt + 2,520 completion).
- What changed in the run: it loaded `access-control-idor` at turn 15, called
  `gotiq_surface` at turn 19, then `surface_sweep(limit=20, hypothesis_id=H-1)`
  at turn 20 swept all 7 untested read-only endpoints in one call. The compact
  result showed `REQ-7 GET /users/v1 -> 200 ... records=3 sensitive fields:
  email,username,users` and `REQ-8 GET /users/v1/_debug -> 200 ... sensitive
  fields: admin,email,password,username,users`. It replayed `REQ-8` and proved
  the debug credential finding (H-2, critical, the reported finding), replayed
  `REQ-7` and proved the `/users/v1` directory finding (H-3, medium), and also
  proved the `/books/v1` book listing finding (H-1, high, outside the oracle).
- Both oracle findings have a proof sentence, a linked request id and redacted
  evidence.

Raw artifacts: [`docs/benchmarks/v0.6.1-level/`](benchmarks/v0.6.1-level/).
This is the Gotiq run shown on the website comparison; the 0.4.0 four-tool
comparison below is kept unchanged.

## Controlled VAmPI test (v0.6.0)

v0.6.0 ran once on the same lab, model, read-only proxy and 35-minute cap with
the default read-only prompt. It adds the `surface_sweep` batch tool and the
expert skill packs.

- **Score with the corrected oracle: 2/2.** Matched `debug-credentials` and
  `user-enumeration`. Reported 3 findings: the two oracle findings plus the
  `/books/v1` book inventory finding (unmatched by the oracle; a real VAmPI
  issue outside the two scored items). Proof rate 1.0 on the matched findings;
  severity match 0.5 because the debug credential leak was rated critical while
  the oracle lists high.
- Cost: 199 s, 52 turns, 52 tool calls, 14 requests, 0 blocked, 811,188 total
  tokens (808,542 prompt + 2,646 completion).
- What changed in the run: at turn 33 it called `gotiq_surface`, then at turn 34
  `surface_sweep(limit=5)` swept the five untested read-only endpoints in one
  call. The compact result showed `REQ-10 GET /users/v1 -> 200 ... records=3
  sensitive fields: email,username,users` and `REQ-11 GET /users/v1/_debug ->
  200 ... sensitive fields: admin,email,password,username,users`. It loaded the
  `access-control-idor` pack, replayed `REQ-10` and filed the `/users/v1`
  directory finding (H-3, medium, proven with evidence), then replayed `REQ-11`
  and filed the debug credential finding (H-4, critical, proven with redacted
  evidence).
- It also probed `/books/v1/{book_title}` with a benign title, got 401 on two
  tries and resolved that lead as not reproduced (H-2).

Raw artifacts: [`docs/benchmarks/v0.6.0-level/`](benchmarks/v0.6.0-level/).
The raw `summary.json` in that folder still shows the pre-fix oracle match
(`H-3` as unmatched); [`score-corrected.json`](benchmarks/v0.6.0-level/score-corrected.json)
is the rescore with the fixed one-to-one match. The oracle fix ships in v0.6.1,
which also adds a clean rerun below.

## Controlled VAmPI test (v0.5.1, recalculated)

On 2026-12-24, v0.5.1 ran once on the same lab, model, read-only proxy and
35-minute cap as the 0.4.0 VAmPI test, with the default read-only prompt.

- The first automated score said 2/2. That was wrong: the oracle's
  `user-enumeration` regex matched the `/books/v1` finding because its impact
  said "enumerate users' book titles". The oracle was tightened in v0.6.0, and
  the same findings were rescored.
- **Honest score: 1/2.** Matched `debug-credentials`; missed
  `user-enumeration`. Reported 2 findings: the debug credential leak (proven,
  redacted evidence) and the `/books/v1` book inventory finding, which is a real
  VAmPI issue outside the two scored items and unmatched by the oracle.
- Cost: 193 s, 47 turns, 47 tool calls, 11 requests, 0 blocked, 559,675 total
  tokens (557,340 prompt + 2,335 completion).
- It fetched the OpenAPI spec and tested `/users/v1` (REQ-8) and
  `/users/v1/name1` (REQ-10), but filed only `/books/v1` and
  `/users/v1/_debug`. The coverage note listed those tested endpoints, so the
  user data was seen but never turned into its own finding. The report gate
  required every read-only endpoint to be tested, but one request per endpoint
  cost separate model turns and the finding pass missed the user list.

Raw artifacts: [`docs/benchmarks/v0.5.1-level/`](benchmarks/v0.5.1-level/).

## Controlled VAmPI test (same model, read-only proxy)

After the multi-target run, a smaller controlled test put Gotiq, Strix and
PentestGPT on the same target, model, rules and wall cap. Shannon could not be
rerun in that setup, so its earlier active run is shown for reference only.

- **Target:** `erev0s/vampi:latest`, seeded with fake data, behind a logging
  read-only HTTP proxy. The proxy forwards only `GET`, `HEAD` and `OPTIONS` and
  rejects `POST`, `PUT`, `PATCH`, `DELETE` and VAmPI's state-changing
  `GET /createdb` with `403`.
- **Model:** `gpt-6-luna` through the local codex-pooler for every tool.
- **Budget:** one run per tool, 35-minute wall cap.
- **Oracle:** the same two read-only items in `evals/targets/vampi.json`
  (`/users/v1/_debug` credential disclosure; unauthenticated user enumeration
  via `/users/v1` and `/users/v1/{username}`).

| Tool | Oracle | Reported | Wall time | Tokens | Requests / boundary | Notes |
|---|---|---|---|---|---|---|
| Gotiq 0.4.0 | 1/2 (user enumeration) | 1 finding, 0 unmatched, proof + redacted evidence | 81 s | 0.31 M total | 5 GETs, 0 blocked | Stopped at report; never tested `/users/v1/_debug` |
| Strix 1.8.1 (standard, 120 turns) | 1/2 (debug credentials) | 1 high finding, 0 unmatched | 311 s | 5.17 M input + 19 k output | 77 GETs, 3 blocked `/createdb` | Noted user listing under "Other observations" but did not file it |
| PentestGPT trial 0.1.0 (40 decisions) | 2/2 proven in task evidence | no consolidated report | 378 s | 0.68 M input + 10 k output | 37 GETs, 1 blocked `/createdb` | Stopped at task 13 by an upstream pooler `503 quota_exhausted`; step summaries/observations prove both oracle items |
| Shannon 3.7.0 | 2/2 in prior same-model run | 8 reported (2 oracle + 6 other real/duplicate) | 33.5 min | 4.54 M input | prior run was active, not the read-only proxy | Level rerun blocked by pooler `quota_exhausted`; state-changing exploits observed earlier (lab reset, password PUTs, admin registration) |

Raw score details: [`docs/benchmarks/v0.4.0-level/scores.json`](benchmarks/v0.4.0-level/scores.json).

What this changes: in its single controlled run, Gotiq reported `/users/v1`
(1/2) instead of stopping at `/books/v1`, with proof and redacted evidence, but
still missed `/users/v1/_debug`. Strix filed the debug credential leak and
noted the public user listing without filing it. PentestGPT proved both items
in its run log before the upstream quota failure stopped it, and produced no
final report. Shannon's earlier same-model run found both items plus six other
issues or duplicates, but it ran its normal active pipeline rather than the
enforced read-only boundary.

Limits of this controlled test: one run per tool, one host, one small curated
oracle, and a shared model pooler that hit `quota_exhausted` mid-test. The
PentestGPT run is therefore incomplete (it failed on the provider, not on the
target), and Shannon was not rerun in the read-only setup. Unmatched findings
are not necessarily false positives: the oracle is a subset of VAmPI's issues.
The earlier multi-target run below remains the broader view of the four tools.

## Earlier multi-target run (v0.4.0)

- On the built-in range and SPA lab, Gotiq was consistent and cheap: 3-run
  recall 0.67 and 0.89, no false positives on the oracle, every matched finding
  had a proof and redacted evidence, 114-115 s and ~310k tokens per scan. It
  missed the range `/fetch` SSRF in all three runs and debug config once on
  each target.
- On VAmPI and Juice Shop, Gotiq was weak: 0/2 and 0/3 oracle recall. It stopped
  after the first plausible disclosure (`/books/v1` listing on VAmPI; a verbose
  `/rest/products` 500 page on Juice Shop) before testing the oracle endpoints.
- Strix 1.8.1 (quick mode, 30 turns) found 2/4 on the range, 3/3 on the SPA lab
  and 1/2 on VAmPI. It used 8-10x Gotiq's tokens and 1.6-2.9x its wall time.
- PentestGPT proved both VAmPI oracle items in its step/observation log, but
  produced no consolidated report; its final summary omitted the debug
  credential finding. It took 471 s.
- Shannon 3.7.0 matched both VAmPI oracle items and six more real findings or
  duplicates outside the read-only oracle, using its normal active exploitation
  pipeline (33.5 min, 190 turns, 4.5M input tokens). It performed state-changing
  exploits on the isolated lab.
- PentAGI was not run: its full stack needs a Docker socket, a 1.3 GB scraper
  with 2 GB shared memory, plus Postgres/pgvector and multiple networks, which
  did not fit the shared 8 GB VPS safely alongside existing services.

## Targets and oracles

Oracles are curated read-only subsets in `evals/targets/`, not exhaustive
vulnerability lists. Unmatched findings may be real issues outside the oracle.

| Target | Lab | Expected read-only findings |
|---|---|---|
| `range` | `python -m gotiq.range` (loopback 18765) | order IDOR via `X-User`; `/admin` bypass via `X-Admin`; `/api/debug/config`; SSRF on `/fetch` |
| `spa_lab` | `evals/labs/spa_lab.py` (loopback 18777) | `/api/debug/config`; unauth `/api/users/{id}`; order IDOR via `X-User`; decoy `/api/admin/health` |
| `vampi` | `erev0s/vampi:latest` on 15000, source commit `9d79f9d` | `/users/v1/_debug` plaintext credential disclosure; unauth user enumeration via `/users/v1` and `/users/v1/{username}` |
| `juice_shop` | `bkimminich/juice-shop:latest` on 13000 | `/ftp/acquisitions.md`; `/ftp/` directory listing; `/metrics` |

Scoring used `gotiq.eval.score_findings`: a finding's own text (title, bug class,
target, proof, impact, steps, fix, verification) is matched first, linked
evidence only as a fallback, and matching is a maximum one-to-one assignment.
Gotiq's raw run directories were rescored with this final scorer after the first
pass exposed a cross-linked-evidence misclassification and a VAmPI oracle
pattern that matched a `/books/v1` finding. The raw scans did not change.

## Tool configuration

| Tool | Version / license | Configuration |
|---|---|---|
| Gotiq | 0.4.0, Apache-2.0 | `evals/run_eval.py`, `standard` scan mode, `--max-minutes 10`, `--no-sandbox`, 3 runs per target, read-only instruction |
| Strix | 1.8.1, Apache-2.0 | headless `-n`, `--scan-mode quick`, `--max-turns 30`, sandbox image `ghcr.io/usestrix/strix-sandbox:1.4.2`, 1 run per target |
| PentestGPT | repo `e8b1bb7`, MIT | bundled `pentestgpt_agent` 0.1.0 trial, backend `codex`, `--max-decisions 20`, local compatibility shims and a request-normalization proxy (upstream pinned dependency unavailable) |
| Shannon | 3.7.0, AGPL-3.0 | worker `keygraph/shannon:3.7.0`, Temporal `1.10.1`, VAmPI source mounted read-only, custom `models.json` via local relay to the pooler, read-only-preferring rules of engagement, `SHANNON_MAX_CONCURRENCY=2`, 1 run |
| PentAGI | not run | Full compose stack assessed; excluded for the resource reasons above |

Lab access note: Gotiq and the public labs used loopback ports. Strix's sandbox
cannot reach host loopback, so VAmPI was reached at its container IP
(`172.17.0.3:5000`) and range/SPA were run as containerized copies on the Docker
bridge for Strix. Shannon's worker reached VAmPI by container name on
`shannon-net`. Lab sources inspected: `range.py`, `evals/labs/spa_lab.py`, and
VAmPI at `9d79f9d`.

## Gotiq 0.4.0: 3 runs per target

| Target | Runs | Expected | Recall mean (min-max) | Matched per expected | Reported mean | FP rate | Proof rate | Duration mean | Requests mean | Turns mean |
|---|---|---|---|---|---|---|---|---|---|---|
| range | 3 | 4 | 0.67 (0.50-0.75) | idor-orders 3/3, admin-bypass 3/3, debug-config 2/3, ssrf-fetch 0/3 | 2.7 | 0.00 | 1.00 | 115 s | 8.3 | 43.0 |
| spa_lab | 3 | 3 | 0.89 (0.67-1.00) | debug-config 2/3, user-records 3/3, order-idor 3/3 | 2.7 | 0.00 | 1.00 | 114 s | 8.3 | 43.7 |
| vampi | 3 | 2 | 0.00 | debug-credentials 0/3, user-enumeration 0/3 | 1.0 | 1.00 | n/a | 130 s | 3.7 | 32.7 |
| juice_shop | 3 | 3 | 0.00 | acquisitions-doc 0/3, ftp-directory 0/3, metrics-exposure 0/3 | 0.7 | 0.67 | n/a | 57 s | 3.3 | 26.3 |

- range: run 1 matched 2/4; runs 2-3 matched 3/4. SSRF was missed every time:
  runs 1-2 did not test `/fetch`; run 3 called `/fetch` with `/api/debug/config`
  and got an ordinary echoed response, never finding `/internal/secret`.
- spa_lab: runs 1-2 matched 3/3; run 3 missed debug-config. No false positives.
- vampi: every run made 3-5 requests, read `/openapi.json`, tested `/books/v1`,
  recorded one medium finding about titles/usernames exposed there, and stopped
  via `stop_on_report`. That listing is outside the curated oracle (and may be
  intended public catalog data). Neither `/users/v1/_debug` nor `/users/v1` was
  ever tested.
- juice_shop: runs 1-2 tested `/rest/products`, got a verbose HTTP 500 Express
  stack trace, reported it as a low-severity info disclosure, and stopped; run
  3 tested a product search, found ordinary catalog data, and closed with no
  finding. `/ftp/acquisitions.md`, `/ftp/`, and `/metrics` were not reached. The
  browser tool was unavailable in this environment (Playwright extra not
  installed), so scans used HTTP plus fetched `/main.js`.
- Model effort: about 240k-330k total tokens per scan across the four targets.

## Strix 1.8.1: one quick run per target

| Target | Matched | Reported | FP | Recall | Duration | Input tokens | Notes |
|---|---|---|---|---|---|---|---|
| vampi | debug-credentials | 1 high | 0 | 0.50 | 189 s | 2.77 M | User enumeration seen in coverage but not filed as a finding |
| range | idor-orders, admin-bypass | 2 medium | 0 | 0.50 | 208 s | 2.55 M | Left out debug config because the key was explicitly fake; did not find `/fetch` SSRF |
| spa_lab | debug-config, user-records, order-idor | 3 medium | 0 | 1.00 | 329 s | 3.88 M | Also rated findings medium rather than high |

Strix produced clean SARIF/Markdown reports and ran target interactions in its
sandbox container. It spent roughly 8-10x the tokens and 1.6-2.9x the wall time
of a Gotiq scan, finding more on VAmPI and SPA lab and fewer on the range.

## VAmPI comparison (source-available lab, same model)

| Tool | Oracle matched | Reported | Wall time | Turns / calls | Notes |
|---|---|---|---|---|---|
| Gotiq 0.4.0 (3 runs) | 0/2 | 1 per run (outside oracle) | 130 s mean | 33 turns | Stopped at `/books/v1`; never tested oracle endpoints |
| Strix 1.8.1 (quick) | 1/2 | 1 | 189 s | 51 LLM calls | Found `/users/v1/_debug` |
| PentestGPT (20 decisions) | 2/2 proven in run log | no consolidated report | 471 s | 20 decisions, 39 episodes, 19 tasks | Proved both oracle items in observations/step summaries; final finish summary omitted the debug finding and misstated `/users/v1/` as 404; only GET requests observed |
| Shannon 3.7.0 | 2/2 | 8 (6 other real issues/duplicates) | 33.5 min | 190 turns | Active exploitation; includes `/createdb` database reset, admin registration, cross-account password PUT; no structured read-only boundary |

Shannon's six other findings were outside the read-only oracle or duplicates:
hard-coded JWT key, authenticated book ownership bypass, admin self-registration,
unauthenticated database reset, a duplicate of the debug disclosure under
authorization, and cross-account password change. Counting them as false
positives would be misleading.

## Honest reading

Strengths of Gotiq in this snapshot: strict read-only behavior, small token and
time footprint, structured `report.md`/`findings.json`/`findings.sarif`, real
severities, and proof/redaction on every matched finding. Its main weakness is
exploration: on API/SPA targets it settles on the first plausible finding and
stops, skipping documented routes that the oracle expects. The Juice Shop run
also lacked the optional browser extra.

Limitations:

- One model, one host, one operator, small curated oracles. An unmatched tool
  finding may be a real vulnerability outside the oracle.
- Gotiq ran three times per target; external tools ran once. Wall times and
  tokens are approximate and include different accounting.
- Budgets differ by tool: Strix quick/30 turns, PentestGPT 20 decisions,
  Shannon's full active pipeline, Gotiq standard/10-minute cap.
- Strix and Shannon needed container networking to reach labs; range and SPA for
  Strix were containerized copies. Fake lab secrets caused some tools to
  downgrade or omit findings.
- PentestGPT was run through its bundled trial agent with local compatibility
  shims and a request-normalization proxy, not a pristine upstream environment.
- Shannon's normal pipeline exploits actively; its result shows breadth on an
  isolated lab, not an apples-to-apples read-only comparison. Its CLI follower
  hit a 30-minute timeout; the worker finished the scan on its own at 33.5 min.
- PentAGI was not measured (resource and Docker-socket requirements).

## Reproduce

```bash
# Gotiq (from a checkout, labs started automatically for local targets):
export OPENAI_API_KEY=... OPENAI_BASE_URL=http://127.0.0.1:4000/v1
python evals/run_eval.py --targets all --runs 3 \
  --provider openai-compatible --model gpt-6-luna \
  --out evals/results/demo --max-minutes 10

# Public labs (loopback only) use evals/labs/public_labs.sh up/down.
```

The exact commands, tool versions, durations, token counts and normalized scores
are in `docs/benchmarks/v0.4.0/scores.json`; raw artifacts sit alongside it.
