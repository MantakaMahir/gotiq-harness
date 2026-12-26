---
name: ldap-and-xpath
description: "Load when a login, search, directory, address book or XML-backed endpoint builds LDAP filters or XPath queries from user input, including blind extraction shapes."
---

# LDAP and XPath injection

## When to use
- Login, search, user lookup, address book, group or permission endpoints backed by LDAP or Active Directory.
- XML-backed stores, config lookups, SAML attribute selectors, document search or XPath expressions built from input.
- You need blind boolean extraction shapes or error-based checks.
- Only test targets in recorded scope. Read-only probes first; writes need approval. Do not lock out domain accounts or run heavy search queries.

## LDAP injection
- Expected result: every probe is compared with a clean value and an escaped control; a broken filter should be rejected or stay literal, never broaden a result or bypass login.

### Understand the filter
- Look for LDAP filter construction in login, search and profile queries, for example `(&(uid={user})(userPassword={password}))` or `(|(cn={q})(mail={q}))`.
- Check escaping of filter metacharacters: `*`, `(`, `)`, `\`, NUL. Inputs that reach the filter unescaped can change filter structure.
- Note whether authentication is a bind with the supplied credentials or a search followed by a local password comparison. A search filter bypass can return a different user record even when the password check later matters.
- Errors such as `LDAPException`, `Invalid DN syntax`, `javax.naming` or `Protocol error` are hints. A directory error alone is not proof.

### Test steps and payloads
1. **Baseline search or login.** Send a known test account value and a wrong value. Record status, body, redirect and error wording. Expected safe result: the wrong value fails with no user data and no directory error.
2. **Wildcard and filter breakout.** Try these in the username, login or search field one at a time:
```text
*
*)(uid=*))(|(uid=*
admin)(|(password=*))
*)(|(objectClass=*))
```
   A typical login filter `(&(uid=USER)(userPassword=PASS))` becomes a broader filter when `USER` contains `*)(uid=*))(|(uid=*`. Expected safe result: the value is escaped as a literal or rejected, the login fails, and the response does not include another test account. Vulnerable result: login succeeds as another test account you own, or the search returns records outside the caller's tenant.
3. **Password field wildcard.** On a login endpoint, keep the username field as your own test user and send `*` or `kaiken*` in the password field. Expected safe result: authentication fails because the account password is not matched by a filter wildcard. Vulnerable result: login succeeds without the real password.
4. **Blind extraction shape.** When response differences are boolean (success/failure, record count, timing), test one character at a time with bounded requests:
```text
admin)(|(userPassword=a*))
admin)(|(userPassword=b*))
admin)(|(userPassword=0*))
```
   Use your own test account or an approved test directory entry. Expected safe result: both true and false character guesses fail or return the same result. Vulnerable result: the guess matching the first character changes success or result count compared with the false guess. Stop at one confirmed character or record and do not extract real passwords.
5. **Search scope abuse.** In search fields, try `*` alone and a filter breakout like `*)(objectClass=*` to check whether the filter already scopes to the caller's base DN and attributes. Expected safe result: search stays within the intended base and attribute allowlist. Vulnerable result: records or attributes outside the allowed scope appear.
6. **Second-order use.** A value stored in a profile or group field may later be inserted into an LDAP filter during lookup or sync. Save a harmless wildcard marker in your own test record and trigger the lookup. Expected safe result: the stored value is escaped on reuse. Vulnerable result: the later lookup broadens or errors.

### Proof rule
- Show the exact parameter, raw filter payload, response and a control with the payload correctly escaped or removed. Proof is a login bypass into a test account you own, a record or attribute outside your allowed scope, or a reproducible blind true/false divergence across repeated controls.
- A directory error message alone is a lead unless it leaks sensitive internals or changes a decision. Do not paste full directory dumps.

### False positive check
- The login failed but showed a different error string because of validation or rate limiting.
- The wildcard returned only your own test record.
- The difference comes from case folding, whitespace or search tokenization in the application layer, not the LDAP filter.
- The server is a mock directory or a local fixture without the production filter.
- The leaked record is public directory data by design.

## XPath injection

### Understand the query
- Look for XML-backed login, search, config or document lookup where input is concatenated into an XPath predicate, for example `//user[username='INPUT' and password='INPUT']`.
- Note whether queries run against XML files, an XML database or an in-memory document. A parser error can identify the XPath engine.
- Check for namespace prefixes, default namespaces and functions allowed by the engine.

### Test steps and payloads
1. **Boolean tautology.** Send a quote and boolean variants in login or lookup fields:
```text
' or '1'='1
' or 1=1 or ''='
admin' or '1'='1
admin' or '1'='1' or 'a'='a
```
   Expected safe result: the input is treated as a literal string, login or lookup fails for a wrong value and the response shows no other test record. Vulnerable result: login succeeds as another test account you own, or the lookup returns records outside the allowed result set.
2. **Error-based.** Send a single quote and an unbalanced bracket to observe whether an XPath or XML parser error appears. Expected safe result: a generic error. Vulnerable result: stack trace, file path or XPath expression text. Error text is a lead; combine it with a boolean or result-set proof.
3. **Blind extraction shape.** When responses differ only by success or record count, test bounded predicates against your own test XML or approved test user:
```text
' or string-length(//user[1]/password)>0 or 'x'='y
' or substring(//user[1]/password,1,1)='a' or 'x'='y
' or count(//user)>1 or 'x'='y
```
   Expected safe result: the response rejects the input or does not vary with the predicate. Vulnerable result: the true predicate returns a different body or status than the false one, repeated across controls. Do not extract real credentials; stop at one confirmed predicate.
4. **Search and attribute scope.** In search endpoints check whether quote breakouts can read other fields or nodes the UI hides, such as internal notes, roles or another tenant's document. Expected safe result: result set and fields are filtered by authorization. Vulnerable result: hidden node or attribute values appear.
5. **XPath 2.0 and extension functions.** If the engine is Saxon or similar, check whether functions like `doc()`, `collection()` or `unparsed-text()` are reachable. Do not read files or make network calls outside scope; confirm with a safe error or a canary only if approved. If not proven, leave it as a hardening note.

### Proof rule
- Show the exact input, the request id, the response difference and a control with the quote escaped or the predicate replaced by a constant. Proof is a login or lookup into a test account you own, a hidden or cross-tenant node, or a reproducible blind boolean divergence across repeated controls.
- For blind XPath, show at least three true/false pairs and the control value; a single timing or error difference is a lead.

### False positive check
- The quote causes a generic validation error before any XPath is parsed.
- Both true and false predicates produce the same response, or the difference is pagination or ordering.
- The returned node is your own test record or public data.
- The input was actually handled by a JSON or SQL layer; see the `sql-injection` or `nosql-injection` pack.
- The error came from an XML parser processing the input as an XML document, not from XPath evaluation.

## Retest property
- LDAP inputs are escaped with a filter encoder or passed through a parameterized filter builder, and XPath inputs are bound through variables or an allowlist. The old wildcard, tautology or blind predicate no longer changes the result while normal login and search work.

## Reporting notes
- Name the store (LDAP directory or XML/XPath engine), endpoint, parameter, payload, request ids, control result and the exact data or account reached. Redact directory attributes, passwords and personal data.
- State whether the finding is authentication bypass, record disclosure, blind inference or only an error leak.

## Limitations
- The sandbox image has no LDAP server, directory client or XPath test harness, and Kaiken scope accepts `http(s)` URLs only. Test only HTTP endpoints that wrap the directory or XML query; do not attempt raw LDAP protocol connections from the sandbox.
- Blind extraction is bounded by the case request budget and rate limits. Use a few predicate probes, not automated extraction loops.
- `http_request` test inputs such as quotes and filter metacharacters need an approved hypothesis whose target fits the URL, or an active-tests/write-tests grant. Write endpoints need `http-write` approval.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`) to compare boolean pairs, `http_body` (MCP: `kaiken_http_body`), `http_batch` (MCP: `kaiken_http_batch`) for a tiny approved boolean matrix, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/users?q=kaiken-baseline")`; for an approved probe `http_request(method="GET", url="{target_url}/users?q=%2A%29%28uid%3D%2A%29%29%28%7C%28uid%3D%2A", hypothesis_id="H-1")`; then `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including login POSTs) needs the `http-write` approval; active tests need a hypothesis approval; `http_batch` needs an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP LDAP Injection: https://owasp.org/www-community/attacks/LDAP_Injection
- OWASP WSTG, Testing for LDAP Injection: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/06-Testing_for_LDAP_Injection
- RFC 4515, LDAP String Representation of Search Filters: https://www.rfc-editor.org/rfc/rfc4515.html
- OWASP XPath Injection: https://owasp.org/www-community/attacks/XPath_Injection
- W3C XPath 3.1: https://www.w3.org/TR/xpath-31/
