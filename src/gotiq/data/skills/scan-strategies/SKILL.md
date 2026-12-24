---
name: scan-strategies
description: "Load when choosing scan depth or approach: quick, standard, deep, diff scope, tool-first, prompt chaining or hybrid."
---

# Scan strategies

## When to use
- You are choosing `--mode` or `--approach` for a Gotiq scan or planning how to spend a limited budget.
- A scan feels stuck, too shallow or too eager to spray requests.
- All strategies share the same recorded scope, gates, approvals, read-only default and proof standard.

## Depth modes
- **Quick:** highest-signal entry points only: auth and access control, debug and admin routes, exposed secrets, obvious injection and SSRF, API docs and surface sweep. Use when time or request budget is small.
- **Standard:** map the main surface, review key business flows and roles, test the strongest leads and prove what you can. Default balanced choice.
- **Deep:** map broadly, cover multiple roles and workflows, test many leads, explore chains and record coverage limits. Only with a budget that matches it.
- **Diff:** restrict attention to changed routes, files, dependencies and config. Trace the diff to its callers and data paths, test the new or changed behavior and run the affected security regression. Do not re-audit the whole system unless the diff reaches a shared control.

## Approach modes
- **Tool-first (`--approach tool`):** use compact deterministic tools as the engine: `surface_sweep`, `batch_probe`, `verify_sqli`, `http_diff`, `http_history`, `http_replay`, OOB listener and short-lived subagents. Read the compact result, replay only suspicious IDs and keep turns short. Best for known target types, recurring scans and tight token budgets.
- **Chain (`--approach chain`):** reason from evidence like an expert tester. Load `exploit-chaining` and the relevant bug-class packs, build hypotheses about how small observations combine, and test one link at a time with request IDs. Use tools to confirm each link. Best for ambiguous apps, business logic, auth flows and multi-step impact.
- **Hybrid (`--approach hybrid`, default):** run surface sweep and probes to map cheaply, then use chain reasoning on the interesting lines and keep both streams in the case. Best default for unfamiliar targets.
- The approach changes guidance, not safety. Scope, budget, approvals, surface ledger, logging and proof gate apply in every mode.

## Choosing with a budget
- Small budget or simple API: quick + tool.
- Unknown app with login or multi-step flows: standard + hybrid, or standard + chain when token budget allows deeper reasoning.
- High-value target with rich API and roles: deep + hybrid.
- Recurring CI scan or changed commit: quick + tool or diff scope.
- Explain the choice in the final summary and lower depth if the request or time budget is nearly spent.

## Token and time discipline
- One compact batch beats many single calls. Do not paste full HTML or large JSON when a sweep line or specific selector answers the question.
- Stop an avenue after two or three equivalent probes without new information. Change path or resolve the lead.
- Keep one hypothesis per distinct issue. Do not stop at the first finding but do not chase low-value noise either.
- Keep state in the case fields, hypotheses and evidence, not in hidden reasoning.

## Finishing
- The report gate needs every discovered read-only endpoint tested or skipped, each proven issue with its own proof and evidence, and honest coverage notes.
- A quick or tool-first scan is allowed to find less. It is not allowed to overclaim or hide what it skipped.
