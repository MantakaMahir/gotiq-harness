---
name: frameworks-and-source-review
description: "Load when source code is in the workspace or the stack is fingerprinted as Django, FastAPI/Flask, Next.js, Express/NestJS, Spring or Rails."
---

# Frameworks and source-aware review

## When to use
- Source code or a repository is mounted in the workspace.
- Headers, cookies, error pages or routes identify a framework and you want stack-specific leads.
- Only test targets in recorded scope. Source review is a map; every finding needs a real request and response.

## Review method
- Trace each route from the router through auth middleware, permission checks, validation, input parsing and the sink (query, file system, HTTP client, template, shell).
- List the check that runs and where. A decorator on one route does not protect a sibling, admin blueprint, older API version or background job.
- Search for the dangerous sink, then work backward to whether user input reaches it without a control.
- Record route, control, sink and the exact request that would prove the gap in `map` before probing.

## Stack notes
- Django: `path()` and routers, middleware order, `@login_required`, DRF permission and object permission classes, `csrf_exempt`, `raw()` and `extra()` SQL, `mark_safe`, `DEBUG` and `ALLOWED_HOSTS`, the admin site and older endpoints. A serializer field without `read_only` can be mass assignment.
- Flask and FastAPI: blueprints and routers, `@jwt_required`, `Depends` auth and permission dependencies, pydantic input models, Jinja2 autoescaping and `|safe`, `send_file` and path joins, debug traceback, OpenAPI docs schema exposure. Check that a dependency is attached to the route that needs it, not only the router.
- Next.js and React SSR: middleware `matcher` gaps and static paths, `getServerSideProps` and server actions authorization, API route handlers, `/_next/image` URL allowlists, source maps, environment values in client bundles, RSC data exposure.
- Express and NestJS: route order, auth and role middleware, validation pipes and whitelist flags, `req.query` object shapes, prototype pollution, `res.send` and template engines, static directory traversal, CORS and proxy trust.
- Spring Boot: `SecurityFilterChain` matcher order, method security annotations, SpEL injection, data binding and mass assignment, actuator exposure, H2 console, path traversal in resource handlers, deserialization and known component CVEs.
- Rails: strong parameters and mass assignment, `before_action` coverage, CSRF skip flags, `render` and `html_safe`, `send_file` path handling, serializers, SQL interpolation and older Rails CVEs.
- Generic: JWT verification code, custom auth decorators, admin routes, file upload handlers, webhook signature checks, SSRF clients and command wrappers.

## Prove it
- Turn each source lead into the smallest live request. Pair it with a control request that should pass or fail.
- A dangerous call with a guard that always runs is not a finding. Note the control that stops it and why you could not bypass it.
- If the target cannot be reached from scope, record the lead and the limit instead of filing a finding.

## Reporting notes
- Cite the file and function as context, then the request id and response excerpt as proof.
- Suggest the fix at the exact control point; note framework-specific mistakes in the retest property.
