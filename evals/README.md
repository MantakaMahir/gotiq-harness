# Gotiq evaluations

Reproducible scoring of `gotiq scan` against known targets.

- `run_eval.py` runs scans and scores them. `--all-modes` runs quick, standard and deep;
  `--baseline` runs the same model with one plain fetch tool and no Gotiq; the cost flags
  add cost and cost per confirmed bug. `python evals/run_eval.py --help`.
- `baseline.py` is the no-Gotiq comparison runner (same model, one read-only fetch tool).
- `targets/` holds the oracle manifests (expected read-only findings per target).
- `labs/spa_lab.py` is a stdlib SPA lab (loopback, fake secrets).
- `labs/stack_lab.py` is a stdlib Next.js and Supabase style lab (loopback, fake secrets).
- `labs/clean_lab.py` is a clean stdlib app with no bugs; any finding there is junk.
- `summarize.py` rebuilds the table in docs/BENCHMARK.md from the saved raw runs.
  `--check` fails when they differ. It never calls a model.
- `labs/public_labs.sh up|down|status` runs the public Docker labs (VAmPI, Juice Shop)
  on loopback only.
- `soak.py` runs several processes on one case and kills some of them. Every
  confirmed write must survive. `python evals/soak.py --minutes 10 --processes 6`.
- `results/` is where run output lands (gitignored by default; pass `--out`).

See [docs/EVALUATION.md](../docs/EVALUATION.md) for scope, scoring definitions and how
to interpret results.
