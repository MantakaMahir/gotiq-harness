# Gotiq evaluation summary

- Tool: gotiq 0.5.1
- Model: gpt-6-luna (provider openai-compatible)
- Scan mode: standard, runs per target: 1
- Timestamp: 2026-12-24T07:25:17.557366+00:00

Oracles are curated read-only subsets, not exhaustive. No finding is not a clean bill of health.

| Target | Runs | Expected | Recall (mean) | Reported (mean) | FP rate (mean) | Proof rate (mean) | Duration (mean s) | Requests (mean) | Turns (mean) |
|---|---|---|---|---|---|---|---|---|---|
| vampi | 1 | 2 | 1.00 | 2.0 | 0.00 | 1.00 | 193 | 11.0 | 47.0 |

## vampi

- run 1: matched 2/2 (missed none); reported 2, false positives 0; exit 2, status final
