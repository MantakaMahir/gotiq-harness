---
name: framework-deep-dives
description: "Load for Django, FastAPI/Flask, NestJS/Express, Next.js, Spring Boot or Rails route, middleware, auth and data-binding details."
---

# Framework deep dives

## Shared method
- Start from the router and follow one request: routing and middleware order, authentication, authorization, validation and binding, handler logic, data access, template or response, background job.
- List the guard that runs and the line that proves it dominates every path. A decorator on one handler does not protect a sibling route, admin blueprint, older API version, static file handler or background job.
- Dangerous sinks to trace backward: raw SQL or query builder fragments, shell and process calls, file paths, URL fetch clients, template render with user input, XML parsers, deserializers, redirect targets and HTML output.
- Source review is a lead map. Every finding needs a live request and response in scope. If dynamic testing is impossible, state the limit.

## Django
- URL patterns and routers: include order, `<path:...>` and `<slug:...>` converters, duplicate routes, admin and DRF routers, older API versions.
- Auth: middleware order, `@login_required`, `@permission_required`, DRF `permission_classes`, object-level `has_object_permission`, custom decorators on function views, staff and superuser checks.
- CSRF: `csrf_exempt`, CSRF cookie or header settings, DRF session auth versus token auth, CORS with credentials.
- Data: ORM `raw()`, `extra()`, `RawSQL`, string interpolation in `annotate` and `order_by`, `.get()` versus filtered querysets, `select_related` and tenant filters.
- Templates and output: `mark_safe`, `|safe`, `format_html` misuse, `JsonResponse` with HTML, debug traceback and `DEBUG`, `ALLOWED_HOSTS`.
- Uploads and files: `FileField` validation, storage paths, `MEDIA_ROOT` serving, archive extraction, image processors.
- Serializers: fields missing `read_only`, `fields = "__all__"`, nested writes, `HiddenField`/`CurrentUserDefault`, mass assignment through `ModelSerializer`.
- Settings: `SECRET_KEY` in client code, environment files, static file serving, debug pages, admin URL hiding (not a control).

## FastAPI and Flask
- FastAPI: router and app dependencies, `Depends` on the route versus the router, `Security` scopes, API key and OAuth2 dependency placement, path operation order, mounts and sub-apps.
- Pydantic models: extra fields accepted, `response_model` filtering, nested object binding, default values, field aliases, `model_config` and query parsing.
- Flask: blueprints, `before_request` coverage, `@login_required` on views, `url_for` and redirects, `render_template_string`, `|safe`, `send_file` and `send_from_directory` joins, debugger pin and traceback.
- Jinja2: autoescaping by file extension, `Markup`, `safe`, `include` with user paths, template injection via `render_template_string` or error pages.
- OpenAPI docs and JSON serialization: inspect the exposed schema for hidden routes, parameters and try-it-out auth.

## NestJS and Express
- Route order and middleware: global guards, controller guards, method guards, route-level `@Public`, `@Roles`, `@UseGuards`, Express middleware mount order and catch-all static handlers.
- Validation: `ValidationPipe` with `whitelist`, `forbidNonWhitelisted` and `transform`; DTO inheritance; query and param parsers; mass assignment into entities.
- Auth: Passport strategies, JWT secret and verification options, cookie versus bearer extraction, refresh token rotation, `@CurrentUser` assumptions.
- Sinks: `child_process`, `eval` and `new Function`, template engines (EJS, Pug, Handlebars), `res.sendFile` and path joins, `fetch` and axios with user URLs, `req.query` object shapes and prototype pollution.
- SSR and static: `express.static` dotfiles and traversal, source maps, error handlers leaking stack traces, trust proxy and rate-limit bypass headers.

## Next.js and React SSR
- Middleware `matcher` gaps, static and public paths skipping middleware, route handler methods, server actions authorization, `getServerSideProps` data exposure, `getStaticProps` secrets.
- API routes under `pages/api` and `app/api`: method checks, CSRF, auth on each handler, body validation, rate limiting.
- `/_next/image` remote pattern allowlist and SSRF, source maps, `.env` values in client bundles, `NEXT_PUBLIC_` leakage, RSC payload and server component data.
- Client routing and state: hidden routes, feature flags, storage tokens, OAuth callback handling, open redirect via `next` or return URLs.

## Spring Boot
- Security filter chain order, request matchers, method security (`@PreAuthorize`, `@PostAuthorize`, `@Secured`), role hierarchy and path matching differences.
- Data binding and mass assignment, `@ModelAttribute`, Jackson polymorphic typing, SpEL in annotations and template expressions, Spring Cloud Function routing expressions.
- Actuator: `env`, `heapdump`, `mappings`, `loggers`, `shutdown`, gateway routes. H2 console, Jolokia, Swagger and error pages.
- Resource handlers and path traversal, static locations, file upload, multipart limits, deserialization and known component CVEs.

## Rails
- Routes and controllers: `before_action` coverage, `skip_before_action`, strong parameters and permitted keys, nested attributes, admin namespaces and older routes.
- Output and files: `html_safe`, `raw`, `render` with user templates, `send_file` and `send_data` paths, Active Storage URLs, JSON serialization exposing internal fields.
- SQL: string interpolation in `where`, `order`, `select` and `pluck`, scope merging and tenant filters.
- Config: CSRF skip, secret key base, credentials files, debug pages, development routes in production.

## Prove it and report
- Cite the route, middleware or guard, and sink in context. Then show the live request that bypassed the guard and the protected data or action reached.
- Keep a control request that passes or fails for the intended reason. Note unexploitable source leads as limits, not findings.
- Suggest the fix at the exact control point with the framework-native mechanism, and name the retest property.
