# Gotiq evaluation summary

- Tool: gotiq 0.6.1
- Model: gpt-6-luna (provider openai-compatible)
- Scan mode: standard, runs per target: 1
- Timestamp: 2026-12-24T07:53:44.007531+00:00

Oracles are curated read-only subsets, not exhaustive. No finding is not a clean bill of health.

| Target | Runs | Expected | Recall (mean) | Reported (mean) | FP rate (mean) | Proof rate (mean) | Duration (mean s) | Requests (mean) | Turns (mean) |
|---|---|---|---|---|---|---|---|---|---|
| vampi | 1 | 2 | 1.00 | 3.0 | 0.33 | 1.00 | 193 | 12.0 | 47.0 |

## vampi

- run 1: matched 2/2 (missed none); reported 3, false positives 1; exit 2, status final
