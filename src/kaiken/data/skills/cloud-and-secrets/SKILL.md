---
name: cloud-and-secrets
description: "Load when the target references cloud storage, metadata services, leaked keys, mobile or JS bundles or infrastructure dashboards."
---

# Cloud exposure and leaked secrets

## When to use
- Public or referenced cloud storage: S3, GCS, Azure Blob, Firebase, CloudFront.
- JS bundles, source maps, environment files, git metadata or mobile config contain keys or endpoints.
- SSRF may reach cloud metadata, internal admin panels, Kubernetes or Docker APIs.
- Use leaked credentials only, minimally and within scope. Never write, delete or enumerate unrelated data.

## Leaked secrets
- Search in-scope scripts, maps and responses for key-shaped strings: cloud access keys, API tokens, OAuth client secrets, database URLs, signing keys and private keys.
- For `.git`, `.env`, backup, config or source map leaks, fetch only the specific file found. Do not run bulk crawlers against out-of-scope assets.
- Classify the key from its format and issuer without printing the full value. Record only a masked prefix and length.
- Validate carefully: identity endpoints or read-only single-resource access, never payment, message or bulk data actions. Get approval if using a credential changes state or accesses customer data.
- Check whether the key is public by design (frontend SDK key with domain restrictions) or privileged. A public key is not a finding unless permissions or data prove abuse.

## Cloud storage probes
- Check for public listing and object reads only on buckets that belong to the target or are explicitly in scope.
- Compare anonymous access with authenticated access. Record status, headers and a small non-sensitive excerpt.
- Check bucket names, subdomains and URLs found in the app, scripts and API docs. Do not guess unrelated tenant names.
- Look for public snapshots, database backups, serverless function URLs and storage CORS misconfigurations.

## Metadata and internal services
- If the target makes outbound requests, test SSRF only in scope. AWS IMDSv1 answers with no special header and no token; IMDSv2 requires a PUT request for a token first. GCP metadata requires the `Metadata-Flavor: Google` header. Azure IMDS requires the `Metadata: true` header.
- The metadata address is not in scope unless the user added it to `scope.allow`; Kaiken scope accepts `http(s)` URLs only. Prefer a callback to your in-scope listener as the first proof, and only probe a metadata endpoint when it is explicitly recorded in scope.
- The sandbox has no cloud CLI. Cloud API checks use `curl` through `terminal` against an in-scope endpoint after the `shell-network` approval, or read-only output the operator provides from outside the sandbox.
- The Kaiken callback listener is HTTP only and binds to loopback by default. There are no DNS callbacks, and a remote target cannot call back to loopback unless the operator opens it with `--oob-network` and a public URL. Use an in-scope controlled HTTP callback host for remote targets.
- Treat metadata responses as sensitive. Prove access to a safe identity document or a single non-sensitive field and redact everything else.
- Check Kubernetes service account paths, Docker API on 2375 or unix socket exposure, etcd, Jenkins, Grafana, Kibana and Spring actuator only when reachable in scope. The sandbox does not include a Kubernetes or cloud client; use `http_request` or `curl` to recorded HTTP endpoints.
- Do not pivot to other hosts or accounts. Report the boundary that was crossed.

## Prove it
- Show one concrete cross-boundary read: an object from a bucket that should require auth, an identity document from metadata, or a valid key reaching a read-only API that proves its privilege.
- Pair with a control request showing normal unauthenticated or unauthorized access fails.
- Redact secrets completely. A finding that prints a live key in the report is a second incident.

## Retest property
- The bucket denies anonymous access, the key is revoked or scoped down, and metadata is blocked at the network or application layer. The old request or key no longer returns the protected data.

## Reporting notes
- Name the asset, key type, how it was exposed, what access was confirmed and how to rotate it.
- Note what you did not access. Never include live credentials or personal data in evidence.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `js_routes` (MCP: `kaiken_js_routes`), `oob_start`, `oob_new_url` and `oob_poll` (MCP: `kaiken_oob`), `terminal` (MCP: `kaiken_sandbox`) for `gitleaks`, `curl` and `rg`, `http_diff` (MCP: `kaiken_http_diff`), `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/config.js")` for an in-scope bundle lead; `terminal("gitleaks dir /workspace --no-banner --redact --exit-code 0 --verbose")` for workspace secrets; `oob_start()` then `oob_new_url(label="ssrf")` before an approved SSRF probe.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network` approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
