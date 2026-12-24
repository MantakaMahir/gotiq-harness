---
name: http-request-smuggling
description: "Load when a target runs behind a CDN or reverse proxy and uses conflicting length or transfer encoding handling."
---

# HTTP request smuggling

## When to use
- A CDN, load balancer or reverse proxy fronts an HTTP server that parses requests differently.
- The stack mixes HTTP/1.1 front ends and back ends, or downgrades HTTP/2.
- Request smuggling can affect other users and poison caches. Use only on an authorized isolated lab or with explicit written approval and a dedicated test path.

## Safety first
- Confirm the front-end and back-end behavior with harmless timing probes before sending anything that could be interpreted as a second request.
- Avoid shared production connections where other real users are active. Use a dedicated test host, path or session when possible.
- Do not chain a smuggling probe into cache poisoning, credential theft or response queue manipulation without separate approval.
- Stop at the first confirmed desync signal and record it.

## Detection classes
- **CL.TE:** front end uses Content-Length, back end uses Transfer-Encoding. A chunked body that looks complete to the front end but under-reads on the back end can delay the next response.
- **TE.CL:** front end uses Transfer-Encoding, back end uses Content-Length.
- **TE obfuscation:** malformed `Transfer-Encoding` spellings, duplicates, whitespace or `xchunked` style variants accepted differently by each hop.
- **H2.CL and H2.TE:** HTTP/2 downgrades where a `content-length` or conflicting header survives the conversion.
- **CL.0:** back end ignores Content-Length on a particular route, for example some method or handler endpoints.

## Probing method
- Use a single fresh connection per probe and hand-build the raw request. Send a benign prefix like `GET /not-found` or a unique token in the smuggled part.
- For time-based detection, point the smuggled request at a path that sleeps or hangs for a short bounded time and compare normal versus probe timing.
- For immediate detection, observe whether the next own request receives a wrong response, an unexpected status or the unique marker.
- Check response body and status carefully. Proxies often normalize malformed requests before the back end sees them.
- Keep timeouts short and probes few. A timeout alone can be network noise; repeat once on a clean connection.

## Prove it
- Show a differential result caused by the desync: a second own request on the same connection receives the smuggled response, or a timed response matches the smuggled path while a control timing stays normal.
- Capture the raw request bytes, proxy and server headers, timestamps and request ids. If your tooling cannot preserve raw bytes, note that limit.
- A 400 error from the proxy is not proof. Proof requires a real queue or parsing difference.

## Retest property
- The front end and back end agree on message boundaries, reject ambiguous headers and normalize transfer encoding. The old raw probe no longer delays or affects the next request and normal traffic still works.

## Reporting notes
- Identify the hop pair, parser behavior, probe class and impact. Include cleanup steps if a cache or connection was affected.
- Do not include a reusable smuggling payload for a live production target.
