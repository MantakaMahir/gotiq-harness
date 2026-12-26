---
name: resource-exhaustion
description: "Load for bounded testing of missing or weak rate limits, pagination and size limits, timeouts, expensive queries, regex cost and resource controls."
---

# Resource exhaustion

## When to use
- Endpoints accept `limit`, `page`, `per_page`, `size`, `range`, `depth`, `batch`, file size, export range or report date windows.
- Login, OTP, search, export, report, image processing, PDF generation, GraphQL queries and webhook fan-out may consume CPU, memory, disk or downstream calls.
- You suspect a missing rate limit, unbounded pagination, very expensive regex or missing timeout.
- Only run bounded, approved probes in recorded scope. Never run denial-of-service floods, stress tests, zip bombs or large exports. Stop at the first signal that the service slows, errors or spends unusual resources.

## What to check
- **Pagination and size limits:** read the API docs and normal response for the documented maximum. Compare `limit=10` with a single larger value such as `limit=1000` or `per_page=100000` and a negative or zero value. Expected safe result: the server clamps, rejects or caps the value and response size stays bounded. Vulnerable result: the server accepts an unbounded value and returns far more records or takes much longer than the documented cap. Do not repeat with larger values.
- **Rate limits:** find endpoints with policy limits: login, OTP, password reset, search, report generation. Check response headers (`RateLimit-Limit`, `RateLimit-Remaining`, `Retry-After`) and documented thresholds. Use a tiny approved burst with `http_batch` (1 to 8 requests) on a non-destructive endpoint only. Expected safe result: 429 or a documented throttle appears before state changes or account lockout. A missing rate-limit header alone is not a finding. Proving a rate-limit gap requires a bounded attempt count and a demonstrated impact, with lockout and account-safety rules respected.
- **Timeouts and expensive work:** test one request with a large but authorized date range, export format or report option that is documented for user input. Expected safe result: a timeout, async job cap or validation error bounds the work. Vulnerable result: the request blocks for a measured, reproducible period or creates a very large job, with a recorded request id and a control with the normal range.
- **Input size and depth:** check maximum body size, JSON nesting depth, array length, number of GraphQL aliases or query depth, multipart parts and decompression. Send one oversized or deeply nested request only if the server documents limits and you have approval. Expected safe result: 413, 400 or a depth-limit error. Vulnerable result: the server accepts and processes a much larger input than allowed, measured with a bounded control.
- **Regular expression cost:** for a search field that accepts user text, try a short bounded pattern such as a repeated character followed by a mismatch on one request and compare with a plain baseline. Do not send catastrophic patterns at length. Expected safe result: response time stays normal or the server rejects the input. Vulnerable result: an input of a few dozen characters consumes seconds of CPU consistently across repeated controls. Treat timing noise carefully.
- **Fan-out and downstream calls:** webhooks, link previews, imports or batch notifications that accept one URL or id per item. A small approved batch may show whether the server multiplies calls without a cap. Expected safe result: item count and destination limits exist. Vulnerable result: one request triggers many callback requests, proven with callback count and an approved small batch. Never point fan-out at third-party hosts.

## Payload shapes
- Pagination and size probes:
```text
GET /api/items?limit=10
GET /api/items?limit=1000
GET /api/items?page=0&per_page=100000
GET /api/items?limit=-1
```
- Expected result: the first request is the baseline; the later requests are clamped, rejected or still bounded in records and bytes. Record the response count, content length and time for each.
- GraphQL depth and alias probes belong to an approved active test; keep aliases few and query depth shallow. Do not run nested-fragment or deep alias exhaustion.

## Proof rule
- Proof is a recorded, bounded measurement: the server accepted an input above its documented or safe limit and produced a concrete effect such as returning more records than permitted, a much larger response, a repeated slowdown across control trials, or a small burst accepted beyond the stated rate limit with a state or account impact.
- A single slow response, a 200 with a large page that is documented, or a missing header is not proof. Preserve the control request, request ids, timings and response sizes, and the exact policy or documented limit that was exceeded.
- For rate limits, show the attempt count, time window, responses and the rule that was promised. Never lock a real account or leave a service degraded.

## False positive check
- The endpoint is documented to return large pages or exports; the limit is intentional and access-controlled.
- A slow response was network jitter, cold cache or a shared CI runner; repeat the control.
- A 429 or CAPTCHA came from a CDN or WAF, not the app; record which layer answered.
- The rate-limit threshold applies per IP, user or endpoint and your test stayed within it.
- The large response contains the same records as the normal response due to pagination overlap or caching.
- The server is a test mock without production limits.

## Limitations
- Kaiken limits concurrent HTTP calls: `http_batch` sends at most 8 requests and needs an active-tests or write-tests grant. Do not use it as a load generator.
- Every `http_request` spends the case budget and has a 20 second deadline. Larger stress tests are outside scope and unsafe for this harness.
- No load or stress tool ships in the sandbox image. Small Python loops through `python_exec` are still bound by scope, budget and approval rules and must not be used to bypass them.
- Evidence for missing limits is often lower severity unless you show real cost, data exposure or account impact. State the limits of your measurement.

## Retest property
- Limits clamp or reject oversized values, timeouts bound expensive work, rate limits return 429 before harm and fan-out caps hold. The old bounded probe no longer exceeds the limit while normal requests still work.

## Reporting notes
- Include the endpoint, parameter, documented or expected limit, exact request, response count and time, control values, approval references and observed impact on the test account or service.
- State what you deliberately did not try and any cleanup. Do not include instructions for large-scale denial of service.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_batch` (MCP: `kaiken_http_batch`) for approved bursts of 1 to 8 requests, `http_diff` (MCP: `kaiken_http_diff`) for comparing bounded responses, `traffic_checks` (MCP: `kaiken_traffic_checks`) for passive checks over recorded responses, `python_exec` (MCP: `kaiken_sandbox`) for timings within limits, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/api/items?limit=10")` then, after approval, `http_request(method="GET", url="{target_url}/api/items?limit=1000", hypothesis_id="H-1")`; for an approved burst `http_batch(requests=[{"method": "GET", "url": "{target_url}/api/search?q=kaiken"}, ...])` with at most 8 items.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; `http_batch` needs an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP API Security Top 10, API4:2023 Unrestricted Resource Consumption: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/
- CWE-400, Uncontrolled Resource Consumption: https://cwe.mitre.org/data/definitions/400.html
- CWE-770, Allocation of Resources Without Limits or Throttling: https://cwe.mitre.org/data/definitions/770.html
- OWASP Regular expression Denial of Service: https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS
- RFC 6585, Additional HTTP Status Codes: https://www.rfc-editor.org/rfc/rfc6585.html
