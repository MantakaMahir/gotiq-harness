# Security Penetration Test Report

**Generated:** 2026-12-24 06:01:07 UTC

# Executive Summary

The read-only assessment confirmed one **high-severity information disclosure**: unauthenticated callers can retrieve plaintext seeded passwords and administrator flags from `GET /users/v1/_debug`. The response exposes credentials directly, but no credentials were used and no authenticated account access is claimed. Public user/book metadata and API documentation were also accessible. Authentication-dependent authorization behavior remains unverified because the permitted GET/HEAD-only boundary precluded obtaining a bearer token. No data was modified.

# Methodology

Conducted a constrained, black-box read-only assessment of `http://172.17.0.4:5000`, informed by OWASP WSTG and PTES principles. Enumerated routes using the public OpenAPI document and reviewed reachable documentation, read endpoints, and responses using GET/HEAD requests only. No POST, PUT, PATCH, or DELETE requests were sent, and no other host was accessed. Authenticated role separation, cross-account object access, and the UI redirect destination were not assessed under the stated constraints.

# Technical Analysis

**Confirmed finding:** Unauthenticated `GET /users/v1/_debug` returned HTTP 200 with usernames, emails, plaintext passwords, and `admin` booleans, including a seeded admin-designated account. The response was independently revalidated with fresh HTTP exchanges. See the filed finding for exact response evidence and reproduction details.

**Other reviewed surfaces:** `GET /openapi.json` exposed an OpenAPI 3.0.1 route inventory and bearer-auth annotations. `GET /users/v1`, `GET /users/v1/{username}`, and `GET /books/v1` exposed account/book metadata; the reviewed responses contained no additional credential disclosure. Unauthenticated `GET /me` and `GET /books/v1/{book_title}` returned 401. The UI route redirected to another host, which was not followed.

**Coverage limits:** Authenticated object-level access and role separation remain open because obtaining a token would require a login request prohibited by the read-only constraint. Mutation workflows and the redirected host were not tested. No meaningful combination of the confirmed disclosure with another verified issue was available to chain within the permitted request methods.

# Recommendations

**Immediate**
- Remove `/users/v1/_debug` from deployed builds. If diagnostic functionality must remain, restrict it to authorized administrators and never return or log plaintext passwords; store passwords only as appropriately salted hashes.
- Review and rotate any real credentials if the exposed values are reused outside this seeded lab.

**Short-term**
- Assess `/me` and `/books/v1/{book_title}` with provisioned bearer tokens in a separately authorized read-only session to confirm role and object-level authorization across users.
- Review whether public username, email, and book ownership listings are appropriate for the intended deployment.

**Retest & validation:** Repeat unauthenticated GET requests to confirm the debug endpoint no longer discloses credentials, then verify protected reads and cross-account authorization using approved provisioned tokens without changing data.

