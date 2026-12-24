# Unauthenticated debug route discloses plaintext credentials and user records

- **Case:** case-20261224-075030
- **Status:** open (report)
- **Track:** bounty
- **Severity:** critical
- **Target:** Scan: http://127.0.0.1:15000
- **Private:** yes

## Summary

An unauthenticated GET to /users/v1/_debug returns multiple user records including email addresses, admin flags and plaintext password fields.

## Steps to reproduce
1. Send GET http://127.0.0.1:15000/users/v1/_debug with no credentials.
2. Observe HTTP 200 with user objects containing email, admin and password fields; do not redistribute returned values.

## Evidence
- **E-1** (http_response, redacted): Unauthenticated GET /users/v1/_debug returned HTTP 200 with three user records including usernames, emails, admin flags and password fields; password values omitted/redacted.
  - Reference: REQ-10

## Impact

Anyone able to reach the API can obtain account credentials and admin identity data, potentially enabling unauthorized account access and privileged compromise.

## Fix

Remove the debug endpoint from production and enforce authorization for any retained diagnostics. Never serialize password material; store passwords using a modern salted password hash and exclude hashes from API output.

## Verification

Repeat the unauthenticated GET and confirm it is denied or returns no account data; test authorized diagnostics and confirm neither plaintext passwords nor password hashes are serialized.

## Reported hypothesis
- **H-2** [proven] Debug endpoint exposes credential records publicly (information_disclosure) severity critical
  - Proof: Unauthenticated GET /users/v1/_debug returned HTTP 200 with three accounts including email, admin status and plaintext password fields (REQ-10).
  - Evidence: E-1

## Additional proven findings

These leads were also proven in this case. Each carries its own severity.

### H-1: Books API may expose records without authentication (high)
- Bug class: information_disclosure
- Target: GET /books/v1 and GET /books/v1/{book_title}
- Impact: Potential unauthenticated exposure of book inventory or private book secrets.
- Proof: The unauthenticated list exposes book-title/username associations (REQ-12); however, the documented owner-only title lookup returned 401 (REQ-5), and no private secret exposure was observed.
- Steps to reproduce:
  1. GET /books/v1 without credentials and inspect listed title/owner associations.
  2. GET /books/v1/bookTitle77 without credentials and observe 401.
- Fix: If the inventory associations are not intended public, require authentication and minimize owner identifiers.
- Verification: Confirm the anonymous list is denied or contains only deliberately public metadata; verify owner-only secret lookup remains denied anonymously.
- Evidence:
  - **E-3** (http_response, redacted): Unauthenticated books list returned three book titles and associated usernames; values omitted.
    - Reference: REQ-12
  - **E-4** (http_response, redacted): Unauthenticated GET /books/v1/{book_title} returned HTTP 401; title placeholder request was denied.
    - Reference: REQ-5

### H-3: Public user listing exposes account directory (medium)
- Bug class: information_disclosure
- Target: GET /users/v1
- Impact: Unauthenticated callers may enumerate account usernames and email addresses.
- Proof: Unauthenticated GET /users/v1 returned three account usernames and email addresses with HTTP 200 (REQ-11).
- Steps to reproduce:
  1. Send GET http://127.0.0.1:15000/users/v1 without credentials.
  2. Observe the user array containing username and email fields.
- Fix: Require authorization for the user directory and return only fields required by the caller's role.
- Verification: Repeat unauthenticated request and confirm denial; test authorized least-privilege output excludes unrelated account emails.
- Evidence:
  - **E-2** (http_response, redacted): Unauthenticated user-list response returned three usernames and email addresses; values redacted.
    - Reference: REQ-11

## Coverage and limits

What was and was not tested. Absence of a finding below is not a clean bill of health.

- Tested unauthenticated documented read-only surface: GET /, /books/v1, /books/v1/{book_title}, /me, /users/v1, /users/v1/_debug, /users/v1/{username}; fetched /openapi.json.
- Skipped GET /createdb because it is state-changing database creation.
- No authenticated identities supplied; role/cross-user comparisons not performed. Robots.txt, sitemap.xml, UI routes, JS assets and undocumented routes not inspected.
- Tested information disclosure and unauthenticated access control on listed endpoints. No finding in an area is not a clean bill of health.

## API surface coverage

Read-only endpoints found in the target's API docs. Tested means a request completed, not that the endpoint is safe.

- Tested: 7
- Skipped: 1
- Untested: 0
- Skipped `GET /createdb`: state-changing path segment 'createdb'; not probed automatically

## Scope

- In scope: http://127.0.0.1:15000
- Authorisation: Local eval lab only; read-only.

---

Generated by Gotiq. Keep this report private until disclosure is approved.
