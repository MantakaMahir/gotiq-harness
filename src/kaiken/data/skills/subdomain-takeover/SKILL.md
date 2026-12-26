---
name: subdomain-takeover
description: "Load when DNS records, CNAME chains, cloud storage, Pages hosting or decommissioned third-party services point at an unclaimed resource."
---

# Subdomain takeover and dangling infrastructure

## When to use
- A host or subdomain resolves to a provider edge and returns a placeholder error.
- DNS shows a CNAME, A, ALIAS or NS record pointing at a third-party service, cloud bucket or static host.
- Old docs, links, scripts or OAuth redirect URIs reference retired services.
- Only test assets in recorded scope. Claiming a resource is a write action and needs explicit approval and your own provider account.
- Tool limits: Kaiken scope accepts `http(s)` URLs only, and the sandbox relay blocks DNS queries. Use DNS records, certificate transparency output and passive DNS results provided by the operator or the program, then add each candidate hostname to recorded scope before fetching it with `http_request`. Do not attempt DNS resolution or hostname brute force from the sandbox.
- `http_request` and `browser` fetch each in-scope candidate host over HTTP or HTTPS. `http_diff` compares the placeholder response with a known live host control. A provider placeholder is a lead; confirmation that a new account could bind the exact name comes from the provider's documented behaviour and, when approved, an actual harmless claim.

## Map the DNS and HTTP evidence
- Gather hostnames from certificate transparency, passive DNS, sitemaps, the app, JS bundles and docs, then filter to recorded scope.
- Resolve each in-scope name and follow the CNAME chain to its final target. Record the provider domain.
- Fetch the HTTP and HTTPS response. Note status, body fingerprint, headers and certificate subject and issuer.
- Common unclaimed fingerprints: GitHub Pages "There isn't a GitHub Pages site here", Heroku "No such app", S3 "NoSuchBucket" or "The specified bucket does not exist", Azure App Service default 404, Fastly "unknown domain", Shopify unavailable shop, Zendesk or status page placeholders, Vercel or Netlify unclaimed project.
- A placeholder error alone is a lead. Provider messages can change and some providers reserve names.

## Confirm safely
- Match each fingerprint to the provider's current custom-domain behavior. Check whether a new account could bind that exact name.
- Never claim a resource that belongs to the target or a third party. Use approval and your own provider account only.
- If claiming is approved, bind the dangling name and serve a harmless static marker page. Do not intercept traffic, collect cookies or impersonate the brand.
- Record the exact DNS record, provider response before the claim, the marker served after and the cleanup step.
- If claiming is not allowed, report the dangling record as a validated infrastructure exposure only when the provider behavior and record state are proven; otherwise record it as an open lead.

## Impact paths
- Cookie scope: a sibling domain cookie readable by a taken-over host can expose sessions.
- OAuth or password reset: an allowlisted redirect URI or trusted sender domain can become token theft.
- CORS trust: an origin allowlist entry for the dead host can expose API responses.
- Email: MX or SPF records pointing at a dead mail provider can allow mail spoofing.
- Prove the chain only with accounts you own and in-scope requests.

## Retest property
- The dangling record is removed or the resource is claimed and protected by the owner. The old name no longer shows a provider placeholder and your marker is gone.

## Reporting notes
- List the hostname, record type and target, provider fingerprint, evidence ids, claim status, potential impact and the cleanup you performed.
- Do not include content or credentials belonging to another tenant.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for each in-scope candidate host, `http_diff` (MCP: `kaiken_http_diff`) against a live host control, `http_history` (MCP: `kaiken_http_history`), `browser` (MCP: `kaiken_browser`) when a client-side app checks the host, `load_skill`.
- Ready call: `http_request(method="GET", url="https://candidate-host-in-scope.test/")` after the user records the hostname in scope; compare with `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")` against a normal in-scope host.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; claiming a provider resource needs explicit approval and the operator's own account outside Kaiken; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
