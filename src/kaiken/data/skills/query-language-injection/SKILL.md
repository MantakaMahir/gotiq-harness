---
name: query-language-injection
description: "Load for injection into JSONPath, JMESPath, OData, Lucene, Cypher, CQL or custom filter expressions. Use the ldap-and-xpath pack for LDAP and XPath."
---

# Query-language injection

## When to use
- A search, filter, sort, selector, authorization rule or export input is interpolated into JSONPath, JMESPath, OData, Lucene, Cypher, CQL or a custom filter DSL.
- A scalar parameter becomes part of an expression built as text instead of being bound as a value.
- Use only in-scope targets. Keep probes read-only and bounded; writes or state changes need approval.
- For LDAP filters and XPath queries, use the dedicated `ldap-and-xpath` pack. This pack covers the other expression languages.

## Map the expression surface
- Find the query documentation, client code, error messages or source that builds the expression. Record the grammar and default operators.
- Note the known-match value `V` and a known-no-match value, and keep auth, sibling fields, pagination and ordering fixed.
- Test query parameters, JSON and form fields, headers, cookies, GraphQL arguments and WebSocket messages.
- Check whether the expression is compiled from a template, a string concatenation or a parameterized parser.

## High-value probes
- **Four-cell boolean matrix.** For each scalar, compare a known value, a quote-only value, and true/false clauses in both quote styles:
```text
V
V' || @.status == @.status || 'V
V' && @.status != @.status && 'V
V" || @.status == @.status || "V
V" && @.status != @.status && "V
```
- Replace the property with the actual record property, for example `status`, `owner` or `id`. Expected safe result: all four cells return the same result as the plain value `V`, or the expression parser rejects the quote. Vulnerable result: the OR/true cells broaden the result set and the AND/false cells narrow it, compared by returned object identities, not only status or length.
- **OData `$filter`.** Compare a normal filter with quote and operator variants:
```text
$filter=name eq 'kaiken'
$filter=name eq 'kaiken' or 1 eq 1
$filter=name eq 'kaiken' and 1 eq 0
```
- Expected safe result: the server validates `$filter` fields and operators or treats the quote as data. Vulnerable result: the expression changes the returned set or leaks a field it should not.
- **Lucene or Elastic query_string.** Try harmless boolean/field clauses such as `status:open`, `*:*` and a quote with parentheses. Expected safe result: query syntax is sanitized or restricted. Vulnerable result: the query returns records outside the caller's tenant or exposes script or field data. Do not run expensive wildcard or deep pagination queries.
- **JSONPath and JMESPath.** Test filter selectors that touch a property the caller should not see, and compare a known object id with a fake id. Expected safe result: the selector is allowlisted and cannot read private fields. Vulnerable result: the response includes hidden or other-tenant fields.
- **Cypher and CQL.** String-built `MATCH` or `WHERE` clauses with quote and comment shapes. Expected safe result: parameters are bound. Vulnerable result: the query returns another graph node or changes state. Do not run destructive Cypher.
- **Second-order stored filters.** Save a harmless quote marker in a saved filter or search you own, then reload it or trigger an export. Expected safe result: the stored expression is parsed as data or rejected; vulnerable result: the marker changes the result set or produces a parser error on the second use.

## Proof rule
- Prove with a structural diff that returned records, field sets or authorization decisions changed, compared by object identities and not only status or length, with a control input that both parsers agree on.
- A quote causing a 500 or an error message is a lead. It becomes proof only when it leaks internals or changes the query result.
- Record the exact expression, endpoint, parameter and request ids for probe and control. Redact secrets and personal data in returned records.

## False positive check
- A quote error comes from a separate validator or JSON parser before the query engine.
- Both true and false cells fail or succeed equally; that points to a broken request, not injection.
- The broadened result is public data the normal query already returns for another filter value.
- A parser error reveals syntax but no data or authorization change.
- The difference comes from pagination, sorting or caching.

## Retest property
- Query inputs stay data through a parameterized parser or strict allowlist, the old expression no longer changes the returned objects or authorization decision, and legitimate search, filter and sort still work.

## Reporting notes
- State the exact query engine, version, input representation and boundary that failed. Keep payloads minimal and separate a robustness bug from a security boundary crossing.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `http_body` (MCP: `kaiken_http_body`), `http_batch` (MCP: `kaiken_http_batch`) for a small bounded boolean matrix, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/search?q=kaiken-baseline")`; then an approved test-input request with one matrix cell and `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; `http_batch` needs an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP WSTG, Testing for NoSQL Injection: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection
- OWASP Query Parameterization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html
- RFC 9535, JSONPath: https://www.rfc-editor.org/rfc/rfc9535.html
- OData URL conventions: https://learn.microsoft.com/en-us/odata/webapi/url-conventions
- Apache Lucene query parser syntax: https://lucene.apache.org/core/9_0_0/queryparser/org/apache/lucene/queryparser/classic/package-summary.html
