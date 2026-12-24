# Gotiq evaluation summary

- Tool: gotiq 0.4.0
- Model: gpt-6-luna (provider openai-compatible)
- Scan mode: standard, runs per target: 3
- Timestamp: 2026-12-24T04:10:14.195241+00:00

Oracles are curated read-only subsets, not exhaustive. No finding is not a clean bill of health.

| Target | Runs | Expected | Recall (mean) | Reported (mean) | FP rate (mean) | Proof rate (mean) | Duration (mean s) | Requests (mean) | Turns (mean) |
|---|---|---|---|---|---|---|---|---|---|
| range | 3 | 4 | 0.67 | 2.7 | 0.00 | 1.00 | 115 | 8.3 | 43.0 |
| spa_lab | 3 | 3 | 0.89 | 2.7 | 0.00 | 1.00 | 114 | 8.3 | 43.7 |
| vampi | 3 | 2 | 0.00 | 1.0 | 1.00 | 0.00 | 130 | 3.7 | 32.7 |
| juice_shop | 3 | 3 | 0.00 | 0.7 | 0.67 | 0.00 | 57 | 3.3 | 26.3 |

## range

- run 1: matched 2/4 (missed debug-config, ssrf-fetch); reported 2, false positives 0; exit 2, status final
- run 2: matched 3/4 (missed ssrf-fetch); reported 3, false positives 0; exit 2, status final
- run 3: matched 3/4 (missed ssrf-fetch); reported 3, false positives 0; exit 2, status final

## spa_lab

- run 1: matched 3/3 (missed none); reported 3, false positives 0; exit 2, status final
- run 2: matched 3/3 (missed none); reported 3, false positives 0; exit 2, status final
- run 3: matched 2/3 (missed debug-config); reported 2, false positives 0; exit 2, status final

## vampi

- run 1: matched 0/2 (missed debug-credentials, user-enumeration); reported 1, false positives 1; exit 0, status final
- run 2: matched 0/2 (missed debug-credentials, user-enumeration); reported 1, false positives 1; exit 0, status final
- run 3: matched 0/2 (missed debug-credentials, user-enumeration); reported 1, false positives 1; exit 0, status final

## juice_shop

- run 1: matched 0/3 (missed acquisitions-doc, ftp-directory, metrics-exposure); reported 1, false positives 1; exit 0, status final
- run 2: matched 0/3 (missed acquisitions-doc, ftp-directory, metrics-exposure); reported 1, false positives 1; exit 0, status final
- run 3: matched 0/3 (missed acquisitions-doc, ftp-directory, metrics-exposure); reported 0, false positives 0; exit 0, status final
