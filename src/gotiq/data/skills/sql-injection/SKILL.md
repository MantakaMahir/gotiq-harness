---
name: sql-injection
description: "Load when testing query parameters, filters, sort fields, login forms or any input reaching a database."
---

# SQL injection

## When to use
- Login forms, search, filters, sort parameters, ids, JSON fields.
- API query builders, reporting and export endpoints.
- Only test targets listed in recorded scope.

## Understand the surface
- Find where input reaches the database: URL params, body, headers (User-Agent, X-Forwarded-For), cookies.
- Collect database hints: error text, ORM, stack traces, boolean differences.
- Check ORM escape hatches: raw queries, ORDER BY interpolation, LIKE patterns, JSON path arguments.
- Note caching and any WAF in front. A block is not proof of safety.

## High-value probes
- Send syntax-breaking benign values and compare errors: `'`, `"`, `\`, `')`, and `1)`.
- Test expression evaluation with arithmetic pairs per dialect, for example `1` vs `2-1` in numeric fields, or `'abc'||'x'`.
- On search fields, send a true and a false boolean condition and compare body length and status.
- Probe sort direction and column position: `asc`, `desc`, and small numeric column indexes.
- Run a short time-based check only if allowed and budget permits, for example `SLEEP(2)` or dialect equivalent. Keep delays short.
- Send JSON and array parameter variants: string, object, array element.
- On likely MongoDB endpoints, try `{"$ne": null}` and `{"$gt": ""}` in JSON login bodies.
- Use automated scanners only where scope allows, and respect rate limits.

## Prove it
- Strongest proof is controlled inference of a harmless value, such as database version or a true condition, shown as a reproducible pair.
- For blind injection, show a boolean or timing difference across at least three repeated trials against baseline.
- Error text alone confirms a bug class. Show that it leaks internals or changes behavior.
- Watch for false positives: generic 500 pages, WAF 403s, and timing noise.
- Do not dump user tables. Use the minimum query that proves execution.

## Retest property
- The same inputs are treated as literal data: boolean and timing pairs no longer diverge, and no database error text appears. The old proof fails while normal queries still return correct results.

## Reporting notes
- Capture parameter, payload, response excerpt, database type and inference method. Redact any real data that appeared.
- Do not paste full dumps or long scanner logs. Base impact on what you demonstrated.
