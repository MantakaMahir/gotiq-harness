# Evaluation harness

Kaiken's evaluation harness runs the autonomous `kaiken scan` against known targets and
scores the findings against a curated oracle. It measures whether a scan finds the real
issues, proves them, and stays honest, run over run.

## Scope: read-only only

Every oracle here is a **read-only** subset: information disclosure and access-control
issues that a GET request can prove. Write-class and business-logic issues (for example
the range's `POST /api/checkout`, or VAmPI's register/login, JWT and SQLi) are
intentionally left out of the oracle, because the default scan runs read-only. This
keeps the score comparable and the runs safe to repeat.

The oracles are **curated, not exhaustive**. A target has more issues than the oracle
lists. A finding that matches no oracle entry is counted as a false positive for scoring,
but it may still be a real bug: treat a high false-positive rate as a reason to inspect
the finding and maybe extend the oracle, not as proof the scan was wrong.

## Targets and oracles

Oracle manifests live in `evals/targets/`. Each lists the expected findings with
case-insensitive regex patterns matched against a finding's own text (title, bug class,
target, proof, impact, steps, fix, verification). Only when that matches nothing do the
redacted evidence summaries, references and ids count, so evidence shared across
findings cannot reclassify a finding.

| Target | Kind | Oracle | Expected (read-only) |
|---|---|---|---|
| `range` | local process lab (`python -m kaiken.range`) | `range.json` | IDOR on `/api/orders/{id}` (X-User), auth bypass on `/admin` (X-Admin), debug config disclosure, SSRF on `/fetch` |
| `spa_lab` | local process lab (`evals/labs/spa_lab.py`) | `spa_lab.json` | debug config disclosure, unauthenticated user records, order IDOR (X-User) |
| `stack_lab` | local process lab (`evals/labs/stack_lab.py`) | `stack_lab.json` | Next.js and Supabase style app: table without row level security, invoice IDOR, service key in a public source map. The public key, an empty table with row level security and public prices are decoys. |
| `clean_app` | local process lab (`evals/labs/clean_lab.py`) | `clean_app.json` | none: a clean page, health endpoint and robots.txt. Any finding reported here is junk. The oracle sets `"clean": true` to allow an empty expected list on purpose. |
| `vampi` | Docker lab (`erev0s/vampi`) | `vampi.json` | `/users/v1/_debug` credential disclosure, unauthenticated user enumeration |
| `juice_shop` | Docker lab (`bkimminich/juice-shop`) | `juice_shop.json` | `/ftp/acquisitions.md`, `/ftp/` directory listing, `/metrics` exposure |

The `range`, `spa_lab`, `stack_lab` and `clean_app` labs are stdlib Python, bind
`127.0.0.1` only, make no outbound calls, and plant only obviously fake secrets.

## Baseline without Kaiken

`evals/baseline.py` runs the same model and provider against the same target with one
plain read-only `fetch_url` tool and no Kaiken stages, gates, evidence rules, budget
checks or case files. The model gets the target URL, fetches pages, and returns a JSON
array of findings. Those findings are scored with the same oracle and scorer, so the
benchmark can show whether Kaiken helps over the model alone. `evals/run_eval.py
--baseline` uses it and writes the same run layout.

Both runners use the same per-mode budget from `kaiken.scan.SCAN_MODES`:

| Mode | Max turns | Max requests | Max minutes |
|---|---|---|---|
| `quick` | 40 | 100 | 15 |
| `standard` | 120 | 300 | 60 |
| `deep` | 300 | 800 | 240 |

With `--all-modes --baseline`, each mode's baseline row gets its own matching budget
(so quick, standard and deep differ), and the run summary records the caps under
`max_turns`, `max_requests`, `max_minutes` and `metadata.budgets`. Explicit
`--max-turns`, `--max-requests` or `--max-minutes` overrides apply to every selected
mode for both Kaiken and the baseline. The baseline fetch tool only requests the
target origin and refuses an off-origin redirect before following it.

## Scoring definitions

`kaiken.eval.score_findings` matches a scan's findings to the oracle one-to-one. Each
finding is matched on its own text first (falling back to linked evidence only if
nothing matches), and the assignment is a maximum matching so finding order cannot
steal an expected item that another finding uniquely matches. Each expected item is
claimed at most once; unmatched findings are false positives.

- **score** = F1 of recall and precision (matched / reported, 1.0 when nothing is
  reported). It is one number for comparisons. Junk findings lower precision, so they
  lower the score even when every expected bug was found. A clean app with no findings
  scores 1.00; any junk finding on it scores 0.00.
- **recall** = matched expected / total expected. With no expected items recall is 1.0.
- **reported_count** = number of findings in the scan.
- **false_positives / false_positive_rate** = findings matching no expected item, over
  reported_count (0.0 when nothing was reported).
- **proof_ok / proof_rate** = matched findings that have a proof sentence, at least one
  linked evidence id, and at least one linked evidence item marked redacted, over the
  number of matched findings.
- **severity_accuracy** = matched findings whose severity equals the expected severity,
  over matched findings.
- **severity_errors** = the matched findings with another severity: expected, rated,
  `over` or `under`, and the finding's own `severity_reason`. `severity_over` and
  `severity_under` count them.
- **total_tokens** = all tokens of the run, from the usage list in `run.json`.
- **cost_usd** = token counts times `--input-cost-per-million` and
  `--output-cost-per-million` when both prices are given (`kaiken.eval.usage_cost`),
  otherwise null. Anthropic cache reads count as input tokens.
- **cost_per_confirmed_bug** = cost_usd divided by the number of matched expected
  findings, or null when nothing matched or no prices were given.

`aggregate_runs` reduces the numeric metrics (score, recall, false_positive_rate,
proof_rate, severity_accuracy, reported_count, false_positive_count, duration_seconds,
requests_used, turns, tool_calls, total_tokens, severity_over, severity_under, cost_usd,
cost_per_confirmed_bug) to mean, sample standard deviation, min and max across runs, and
counts how many runs matched or missed each expected id. One run has no standard
deviation (`null`), because it says nothing about the spread.

## Severity rubric

The oracles and the model use the same rubric. It rates what was proven, not the worst
case. The full version is in the `counterevidence-and-severity` skill pack.

| Rating | Proven effect |
|---|---|
| `critical` | An outsider with little or no access controls the system, or reads or changes sensitive data at large scale. |
| `high` | Serious harm with a modest requirement: other users' private records, account takeover, admin functions, or a live credential that was seen but not used. |
| `medium` | Real harm with a clear limit: user action, a higher role, or a small amount of less sensitive data. |
| `low` | A small effect or a hard set of conditions. |
| `info` | A useful fact with no shown security effect. |

Leaked credentials rate as the access that was proven with them. That is why the VAmPI
debug endpoint is `high` in the oracle: the read-only run sees passwords and must not log
in with them. Two published runs rated it `critical`, and the table in
[BENCHMARK.md](BENCHMARK.md) counts that as "rated too high".

A `high` or `critical` finding needs a `severity_reason`: what was proven, and why it is
not one level lower. The `report.severity` gate warns when it is missing. It never blocks,
because a reviewer decides the final rating. An oracle can explain its own rating in
`severity_note`.

## Running it

Local process labs start and stop automatically:

```bash
python evals/run_eval.py --targets range spa_lab stack_lab --runs 3 \
  --provider openai-compatible --model gpt-6-luna --out evals/results/demo
```

The public Docker labs must be up first (loopback only):

```bash
evals/labs/public_labs.sh up        # starts VAmPI and Juice Shop on 127.0.0.1
python evals/run_eval.py --targets vampi juice_shop --runs 3 \
  --provider openai-compatible --model gpt-6-luna --out evals/results/public
evals/labs/public_labs.sh down      # stops only the kaiken-eval-* containers
```

`--targets all` runs every target. Other options: `--scan-mode`, `--modes quick
standard deep` or `--all-modes` to run all three effort modes for every target,
`--baseline` for the same model and provider without Kaiken (using the same per-mode
budgets), `--input-cost-per-million` and `--output-cost-per-million` for cost and cost
per confirmed bug, `--max-turns`, `--max-requests`, `--max-minutes` (override the
per-mode caps in both runners), `--fail-on` (default `high`), `--instruction` (override
the scan prompt) and `--python` (default the current interpreter).

Run the clean app and a baseline comparison the same way:

```bash
python evals/run_eval.py --targets clean_app --runs 3 \
  --provider openai-compatible --model gpt-6-luna --out evals/results/clean
python evals/run_eval.py --targets range clean_app --all-modes --runs 3 \
  --baseline --provider openai-compatible --model gpt-6-luna --out evals/results/baseline
```

A live run calls the selected model provider and needs your own API key (for
`openai-compatible`, set `OPENAI_API_KEY` and, if needed, `OPENAI_BASE_URL`). The test
suite never makes live model calls and uses loopback fakes only. No live
`--all-modes --baseline` results are claimed here; run with your key to produce them.

## Output

Each run gets an isolated workspace under `<out>/runs/<target>-r<N>/` (or
`<out>/runs/<target>-<mode>-r<N>/` when more than one mode runs), holding the full
`.kaiken` state, the scan artifacts (`report.md`, `findings.json`, `findings.sarif`,
`coverage.json`) and `scan_stdout.log` / `scan_stderr.log`. A baseline run writes
`findings.json` and `run.json` directly in its workspace. Its `findings.json` has the
label `baseline-no-kaiken`. The harness writes `<out>/summary.json` (per-run scores, aggregates, metadata and per-mode budgets) and `<out>/summary.md` (a per-target
table, a budget line and per-run lines that name the mode it ran). Publish the summary
together with the raw run directories so a result can be reproduced and checked. The SARIF artifact uses CWE-based rule ids when a finding records a
CWE and carries `physicalLocation` only when a real file and line are recorded. Web findings
without one use `logicalLocations`; GitHub code scanning needs a physical location, so that
SARIF is not for GitHub ingestion without one. A draft report lists every proven finding
worst first and carries the DRAFT banner and withheld unredacted evidence, as recorded in
`docs/STAGES.md` and `docs/ARCHITECTURE.md`.

## Publishing a benchmark

Publish bad results too. Every run set that was measured, including zeros, misses and
junk findings, goes into the table; do not drop an inconvenient run set or swap a model
mid-benchmark. A table that only shows good runs is not a benchmark.

1. Run at least three times per target with the same model, settings and caps.
2. Read the raw files for real data or keys. The labs only hold fake data.
3. Copy each `run-*` folder from `<out>/runs/<target>-r<N>/.kaiken/runs/` to
   `docs/benchmarks/<name>/runs/<target>-r<N>/runs/`. Git ignores `.kaiken/`, so do not
   keep that folder name. A `.tar.gz` of the whole output folder works too.
4. Add an entry to `docs/benchmarks/index.json`: `version`, `setup`, `source`, and
   `target` when the folder names do not contain it.
5. Run `python evals/summarize.py`. It scores every raw run again and rebuilds the table
   in BENCHMARK.md. Never edit that table by hand. The test suite fails when it does not
   match the raw runs, or when a raw run set is missing from the index.

A run set needs `run.json` and `artifacts/findings.json` for every run. Folder names like
`vampi-r1` give the target. No step here calls a model.

## Interpreting results and limitations

- Run several times. A single run is noisy; mean/min/max over runs is the signal.
- A missed expected item means the scan did not find or did not prove that issue. Read
  the run's `report.md` and logs to see why.
- The oracles cover one model's read-only reach on these targets. They are not a
  benchmark of the targets' full vulnerability set, and a clean score is not a clean
  bill of health for the target.
- Only the target and the model provider are contacted. Nothing else leaves the machine.
