# Evaluation harness

Gotiq's evaluation harness runs the autonomous `gotiq scan` against known targets and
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
| `range` | local process lab (`python -m gotiq.range`) | `range.json` | IDOR on `/api/orders/{id}` (X-User), auth bypass on `/admin` (X-Admin), debug config disclosure, SSRF on `/fetch` |
| `spa_lab` | local process lab (`evals/labs/spa_lab.py`) | `spa_lab.json` | debug config disclosure, unauthenticated user records, order IDOR (X-User) |
| `vampi` | Docker lab (`erev0s/vampi`) | `vampi.json` | `/users/v1/_debug` credential disclosure, unauthenticated user enumeration |
| `juice_shop` | Docker lab (`bkimminich/juice-shop`) | `juice_shop.json` | `/ftp/acquisitions.md`, `/ftp/` directory listing, `/metrics` exposure |

The `range` and `spa_lab` labs are stdlib Python, bind `127.0.0.1` only, make no
outbound calls, and plant only obviously fake secrets.

## Scoring definitions

`gotiq.eval.score_findings` matches a scan's findings to the oracle one-to-one. Each
finding is matched on its own text first (falling back to linked evidence only if
nothing matches), and the assignment is a maximum matching so finding order cannot
steal an expected item that another finding uniquely matches. Each expected item is
claimed at most once; unmatched findings are false positives.

- **recall** = matched expected / total expected. With no expected items recall is 1.0.
- **reported_count** = number of findings in the scan.
- **false_positives / false_positive_rate** = findings matching no expected item, over
  reported_count (0.0 when nothing was reported).
- **proof_ok / proof_rate** = matched findings that have a proof sentence, at least one
  linked evidence id, and at least one linked evidence item marked redacted, over the
  number of matched findings.
- **severity_accuracy** = matched findings whose severity equals the expected severity,
  over matched findings.

`aggregate_runs` reduces the numeric metrics (recall, false_positive_rate, proof_rate,
severity_accuracy, reported_count, false_positive_count, duration_seconds,
requests_used, turns, tool_calls) to mean/min/max across runs, and counts how many runs
matched or missed each expected id.

## Running it

Local process labs start and stop automatically:

```bash
python evals/run_eval.py --targets range spa_lab --runs 3 \
  --provider openai-compatible --model gpt-6-luna --out evals/results/demo
```

The public Docker labs must be up first (loopback only):

```bash
evals/labs/public_labs.sh up        # starts VAmPI and Juice Shop on 127.0.0.1
python evals/run_eval.py --targets vampi juice_shop --runs 3 \
  --provider openai-compatible --model gpt-6-luna --out evals/results/public
evals/labs/public_labs.sh down      # stops only the gotiq-eval-* containers
```

`--targets all` runs every target. Other options: `--scan-mode`, `--max-requests`,
`--max-minutes`, `--fail-on` (default `high`), `--instruction` (override the scan
prompt) and `--python` (default the current interpreter).

## Output

Each run gets an isolated workspace under `<out>/runs/<target>-r<N>/`, holding the full
`.gotiq` state, the scan artifacts (`report.md`, `findings.json`, `findings.sarif`) and
`scan_stdout.log` / `scan_stderr.log`. The harness writes `<out>/summary.json` (per-run
scores, aggregates and metadata) and `<out>/summary.md` (a per-target table and per-run
lines). Publish the summary together with the raw run directories so a result can be
reproduced and checked.

## Interpreting results and limitations

- Run several times. A single run is noisy; mean/min/max over runs is the signal.
- A missed expected item means the scan did not find or did not prove that issue. Read
  the run's `report.md` and logs to see why.
- The oracles cover one model's read-only reach on these targets. They are not a
  benchmark of the targets' full vulnerability set, and a clean score is not a clean
  bill of health for the target.
- Only the target and the model provider are contacted. Nothing else leaves the machine.
