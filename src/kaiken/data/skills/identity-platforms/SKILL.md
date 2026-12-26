---
name: identity-platforms
description: "Load for Active Directory, Auth0, Firebase or Supabase identity, token, rule, tenant and storage boundaries."
---

# Identity platforms

## When to use
- The target uses Active Directory or Kerberos, Auth0, Firebase or Supabase for login, tokens, data or storage.
- You have a low-privilege test identity and need to check tenant, role or token boundaries.
- Only use test accounts you own or identities the engagement provides. Do not lock out accounts, spray production users or change tenant settings.

## Tool limits you must plan around
- Kaiken scope accepts `http(s)` URLs only. The sandbox image has no Active Directory, LDAP, Kerberos or SMB client tooling and its network is off until the operator records the `shell-network` approval.
- Active Directory checks such as Kerberoasting, AS-REP roasting, delegation, AD CS and NTLM relay need operator-provided tooling and output outside Kaiken, or an isolated lab approved separately. Do not claim you ran them from the sandbox.
- Auth0, Firebase and Supabase checks are mostly HTTP and work through `http_request`; Supabase Realtime subscriptions use `websocket`. Use `python_exec` for local JWT claim decoding and `read_file`/`search_files` on downloaded configuration or source in the workspace.

## Active Directory
- First map the domain, naming context, DCs, LDAP and LDAPS, SMB signing, Kerberos and which ports are reachable from the in-scope network.
- Recon: LDAP rootDSE, anonymous bind limits, SMB null sessions, username-less Kerberos pre-auth for user enumeration if allowed, SPN and service account discovery.
- Credential attack shapes: Kerberoasting (request a service ticket for an SPN and test offline), AS-REP roasting (accounts without pre-auth), password spray only with a small approved list and lockout math.
- Delegation: unconstrained, constrained and resource-based constrained delegation. Check who can write `msDS-AllowedToActOnBehalfOfOtherIdentity` and whether a service account can impersonate a privileged user.
- AD CS: find enterprise CAs and templates. Check ESC conditions such as enrollee-supplied subject, SAN, client authentication EKU, writable template ACL, agent enrollment and issuance policy gaps.
- NTLM coercion and relay: map signing, SMB, LDAP and HTTP endpoints. Use coercion only in an isolated lab or with explicit approval; prove the authenticated relay target.
- DACL and object abuse: generic all/write, write owner, write DACL, shadow credentials and key credentials. Prove a single permission change the engagement allows, never broad forest changes.
- Newer Windows Server features such as dMSA and BadSuccessor are version-specific; verify OS and functional level before claiming a path.

## Auth0
- Collect tenant domain, client ID, callback and logout URLs, allowed origins, audience and scopes from config, JS bundles or mobile apps. A client ID is public; a client secret is not.
- OAuth/OIDC checks: redirect URI allowlist (exact match, wildcard, path traversal, open redirect), response type and PKCE, state and nonce, audience confusion (token for API A accepted by API B), implicit or password grants and refresh token rotation.
- Organizations: test whether a user from tenant A can reach tenant B by invitation, email domain, organization header, token claim or invitation acceptance.
- Rules and Actions: look for user-controlled fields passed into redirects, claims, database queries or HTTP requests. Custom database scripts can leak credentials or trust client input.
- MFA: check whether it is enforced per application and per sensitive action, whether recovery and enrollment flows skip it, and whether a token issued before MFA is accepted after the challenge.
- Management API: a leaked management token is high impact. Check its scopes and expiry, and prove only a read against a test tenant resource.
- Account takeover: email verification, password reset, linking, invitation and social login flows can bind the wrong identity. Prove with two test accounts.

## Firebase
- From web or mobile config collect project ID, API key, auth domain, app ID, storage bucket, messaging sender and database URL. These values are public; security depends on rules and backend authorization.
- Firestore: inspect rules for public read/write, recursive wildcards, missing `request.auth`, weak `resource.data` ownership checks, tenant fields and admin SDK bypass paths. Test with an unauthenticated client and two authenticated test users.
- Realtime Database: check rules for `.read`/`.write` at root, inheritance and cascading grants, query constraints and `auth.uid` binding.
- Cloud Storage: rules for public reads, list, cross-user write, path and size checks. Test download URLs and direct storage requests.
- Auth: check enabled providers, anonymous auth, email enumeration, custom token handling, ID token verification on backend endpoints and token revocation.
- Cloud Functions and callable functions: do not assume they are protected; check whether they verify auth and App Check on the server, and whether they trust caller-supplied user IDs.
- App Check: missing enforcement can allow calls from outside the app. Treat it as a defense layer, not authorization.
- Multi-tenant projects: verify tenant IDs and custom claims are enforced in rules and functions, not only filtered in the UI.

## Supabase
- Public anon key is designed for client use. The `service_role` key bypasses Row Level Security and must never appear in client code. Look for leaked service keys, database URLs and JWT secrets in bundles, env files and repos.
- PostgREST and client APIs: test table and view reads, filters, ordering, embedded relations (`select=*,relation(*)`), RPC calls, upserts and deletes with the anon key and with two test users.
- Row Level Security: confirm RLS is enabled on every table, view and storage object. Check policies for `using (true)`, missing `with check`, missing tenant filter, role leaks, policies on views and security definer functions.
- RPC: call functions as anonymous and as a low-privilege user with foreign IDs. Security definer functions may run as owner and skip RLS.
- Storage: public buckets, list and wildcard access, signed URL reuse across tenants, path ownership and upsert permissions.
- Realtime: subscribe to channels and tables as an authenticated user; check whether row filters and RLS apply to realtime.
- Auth settings: email confirmation, password policy, magic links, redirect URL allowlists, OAuth providers, JWT expiry and refresh token rotation.
- Database: direct Postgres exposure, pooler credentials, migration files and edge functions with weak verification.

## Prove it
- Show two test identities, the request as the low-privilege or anonymous caller, and the protected data or action reached.
- A public API key, tenant ID, client ID or login page is not a finding by itself. Prove a broken rule, token boundary or data reach.
- Redact tokens, cookies, secrets and personal data. Never lock out, delete or modify real users.

## Retest property
- RLS, rules, guards and tenant filters apply to every read and write path; tokens are validated with correct audience and issuer; MFA and recovery flows enforce the same boundary; leaked keys are rotated. The old request fails while normal login and data access work.

## Reporting notes
- Name the platform, project or tenant, rule or configuration file, test identities, request IDs and exact data reached.
- Explain the smallest rule, policy or backend check that fixes it, and whether the issue affects one tenant or all tenants.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `websocket` (MCP: `kaiken_websocket`) for Supabase Realtime, `browser` (MCP: `kaiken_browser`) for hosted login flows, `oob_start` (MCP: `kaiken_oob`) for loopback redirect callbacks, `python_exec` (MCP: `kaiken_sandbox`) for local token decoding, `read_file` and `search_files`, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/.well-known/openid-configuration")` for an Auth0/tenant config; `http_request(method="GET", url="{target_url}/rest/v1/orders?select=*", headers={"apikey": "anon-key", "Authorization": "Bearer <test-user-token>"})` for a Supabase table with your test account.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; WebSocket sends need `http-write` and test-like messages need an active-tests grant; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
