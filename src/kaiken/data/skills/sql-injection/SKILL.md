---
name: sql-injection
description: "Load when testing query parameters, filters, sort fields, JSON fields, headers or login forms that reach SQL."
---

# SQL injection

## When to use
- Login forms, search, filters, sort parameters, ids, JSON fields, report and export endpoints.
- Parameters that reach a SQL query builder, raw query, ORM escape hatch or stored procedure.
- Only test targets listed in recorded scope. Keep probes minimal and do not dump user tables.

## Understand the surface
- Find where input reaches the database: URL params, JSON or form body, headers such as `User-Agent` and `X-Forwarded-For`, cookies, GraphQL arguments and sort or column selectors.
- Collect database hints from errors, ORM, stack traces, boolean differences and response timing. Do not trust a single error string or banner.
- Check ORM escape hatches: raw queries, `ORDER BY` interpolation, `LIKE` pattern building, JSON path arguments, dynamic table or column names and report builders.
- Note caching, a WAF or a reverse proxy. A WAF block is not proof of safety and a 403 is not proof of injection.
- Identify likely dialect from the stack and responses: MySQL/MariaDB, PostgreSQL, SQLite, Microsoft SQL Server (MSSQL) or Oracle. The same payload rarely works on all five.
- MongoDB and other NoSQL stores are covered in the `nosql-injection` pack.

## High-value probes
### Baseline and error probes
- Send one normal value and record status, body length, JSON shape and error text. Send a harmless quote inside one parameter: `'`, `"`, `\`, `')`, `1)`.
- Expected safe result: the quote is treated as data and the response matches the normal baseline. A database syntax error or a new 500 is a lead; it becomes proof only when it leaks internals or a control confirms query influence.
- Probe sort direction and column position with `asc`, `desc` and small numeric column indexes. Expected safe result: invalid sort values are rejected or mapped to an allowlist.

### Boolean-based blind
- On a filter or search field, compare a true and a false condition with the same syntax:
```text
' AND '1'='1
' AND '1'='2
```
- Other useful pairs by dialect:
```text
' OR '1'='1' -- 
' AND 1=1 -- 
' AND 1=2 -- 
```
- Expected result: true and false pairs return different bodies or record sets, while the normal value returns the baseline. The pair must differ only in the boolean condition. Repeat the true and false requests at least three times to rule out caching and noise.
- Control: send the same pair with the quote escaped or with the condition replaced by a literal equal value. If both diverge equally, it is not injection.

### Error and UNION-based inference
- Find the column count with `ORDER BY n` or `UNION SELECT NULL` lists, then extract a harmless database value such as the version or a constant marker. Use the dialect's placeholder and comment style:
```text
MySQL:      ' UNION SELECT NULL,version(),NULL -- 
Postgres:   ' UNION SELECT NULL,version(),NULL -- 
SQLite:     ' UNION SELECT NULL,sqlite_version(),NULL -- 
MSSQL:      ' UNION SELECT NULL,@@version,NULL -- 
Oracle:     ' UNION SELECT NULL,banner,NULL FROM dual -- 
```
- Expected result: the page renders the database version or your marker in a column position that matches the original column count. If the column count or type is wrong, the error or layout changes; record that as a lead and adjust once.
- Do not dump user tables. Use the minimum query that proves execution, such as a constant marker, database version or current database name, and redact any real data that appears.
- Dialect notes:
  - **MySQL** uses `-- ` (space required), `#` and `/* */` comments, `CONCAT()` and `SLEEP(seconds)`.
  - **PostgreSQL** uses `--`, `||`, `CAST`, `current_database()`, `version()` and `pg_sleep(seconds)`; stacked queries may be allowed in some drivers.
  - **SQLite** uses `--`, `||`, `sqlite_version()` and `sqlite_master`; there is no `SLEEP`, so use boolean inference.
  - **MSSQL** uses `--`, `+` for string concatenation, `WAITFOR DELAY '0:0:2'`, `@@version` and `ISNULL`.
  - **Oracle** uses `--`, `||`, `dual`, `ROWNUM` and `dbms_lock.sleep(seconds)`; errors and types differ from the others.

### Time-based blind
- Use short delays only when boolean inference is unavailable and the request budget allows it. Repeat each measurement three times against a baseline:
```text
MySQL:       ' AND SLEEP(2) -- 
Postgres:    ' AND pg_sleep(2) IS NULL -- 
MSSQL:       '; WAITFOR DELAY '0:0:2' -- 
Oracle:      ' AND dbms_lock.sleep(2)=1 -- 
```
- Expected result: the true delay request is consistently slower than the immediate control by roughly the requested delay, across repeated trials. A single slow response, WAF delay or network jitter is not proof. Keep delays short and respect rate limits.

### Second-order injection
- A second-order bug stores a value in one request and uses it later in a different query, export, report, admin view or job. The first request may return a completely normal response.
- Plant a harmless marker payload in a profile, display name, support ticket, filename or saved filter that you own:
```text
kaiken'||(SELECT 'KAIKEN-2ND')||'
```
- Then trigger the second use: open the admin list, request the export or report, or wait for the scheduled job. Expected safe result: the stored value is escaped or bound as data when reused. Vulnerable result: the second response contains your marker where only an expression result could appear, or a database error refers to the stored value.
- Second-order probes involve writes and admin views. Get approval and use your own test records.

### Automated confirmation with sqlmap
- `sqlmap` is in the sandbox. Run it only on an approved active hypothesis with low level and risk, one thread and a short timeout:
```bash
sqlmap -u "{target_url}/?id=1" --batch --smart --level 1 --risk 1 --threads 1 --timeout 10 --retries 0 --flush-session --output-dir=/tmp/kaiken-sqlmap
```
- It needs the operator's `shell-network` approval because sandbox network is off by default, and the sandbox relay only reaches recorded host and port pairs. Its output is a lead: confirm the reported injectable parameter with a manual pair of `http_request` calls and a control, and keep the request ids. Do not raise risk or level or use dump options on production data.
- If sqlmap finds nothing, that is not proof of safety. Manual boolean, UNION or second-order probes may still reach a query the scanner did not model.

### Request shapes and tool limits
- `http_request` sends JSON, form or raw bodies and can set headers, but any request with a body needs the `http-write` approval. Test inputs such as quote payloads need an approved hypothesis whose target fits the URL, or an active-tests grant.
- `http_batch` sends 1 to 8 concurrent requests and needs an active-tests or write-tests grant. Use it only for tiny controlled true/false matrices, not for load.
- `http_diff` compares two recorded requests so a blind boolean difference is visible in status, body or JSON fields.

## Proof rule
- The strongest proof is controlled extraction of a harmless value or a reproducible boolean pair with a clean control: true and false conditions diverge under the same request shape while the baseline or escaped control does not.
- For UNION or error-based proof, show the injected expression result (database version, constant marker) in the response at the expected column, with a control query that returns the normal page.
- For time-based proof, show at least three repeated trials of the delay against a baseline and a non-delay control, with a bounded effect.
- For second-order proof, show the stored marker, the second trigger request and the response or database error that reflects it, with an unmodified stored value as control.
- Error text alone confirms a bug class. Show that it leaks internals or changes query behaviour. Do not paste full dumps or long scanner logs.

## False positive check
- A generic 500 page, WAF 403, rate-limit page or CDN error appears for many inputs including the control.
- The quote changes a JSON or template rendering path without reaching SQL.
- Boolean differences are caused by caching, pagination, random content or the parameter being ignored.
- Timing noise from load or rate limiting; repeat on clean connections and compare distributions.
- sqlmap reports an injectable parameter that a manual control request also reproduces without the payload.
- The vulnerable value belongs to your own test account and the normal query would return it anyway.

## Retest property
- The parameter is bound as a typed value through a parameterized query or ORM API. The old boolean, UNION, timing or second-order proof no longer diverges or returns the marker, and normal queries still return correct results.

## Reporting notes
- Capture parameter, request id, payload, response excerpt, database type and inference method. Redact any real data that appeared.
- Base impact on what you demonstrated: authentication bypass, read of a specific value, blind inference or second-order execution. State what you did not extract.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `http_batch` (MCP: `kaiken_http_batch`), `http_body` (MCP: `kaiken_http_body`), `terminal` and `python_exec` (MCP: `kaiken_sandbox`) for sqlmap and small differential scripts, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/search?q=kaiken-baseline")` for the baseline; for an approved probe `http_request(method="GET", url="{target_url}/search?q=kaiken%27%20AND%20%271%27%3D%271", hypothesis_id="H-1")`; sqlmap through `terminal("sqlmap -u \"{target_url}/?id=1\" --batch --smart --level 1 --risk 1 --threads 1 --timeout 10 --retries 0 --flush-session --output-dir=/tmp/kaiken-sqlmap")` after `shell-network` approval.
- Approval: read-only GET requests with a plain baseline need no approval. Any write request, method override or request with a body needs the `http-write` approval; test inputs need an approved hypothesis whose target fits the URL or an active-tests/write-tests grant; sandbox network tools need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP SQL Injection: https://owasp.org/www-community/attacks/SQL_Injection
- OWASP WSTG, Testing for SQL Injection: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
- CWE-89, SQL Injection: https://cwe.mitre.org/data/definitions/89.html
- sqlmap usage: https://github.com/sqlmapproject/sqlmap/wiki/Usage
- SQLite expressions: https://www.sqlite.org/lang_expr.html
- PostgreSQL string functions and operators: https://www.postgresql.org/docs/current/functions-string.html
- MySQL string functions: https://dev.mysql.com/doc/refman/8.0/en/string-functions.html
