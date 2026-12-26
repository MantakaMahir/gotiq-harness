---
name: grpc
description: "Load when a target exposes gRPC or gRPC-Web over HTTP/2, reflection, health checks or protobuf services, and you need honest tool limits."
---

# gRPC

## When to use
- A target exposes gRPC on HTTP/2 (h2 or h2c), gRPC-Web over HTTP/1.1, a reflection service, a health service or protobuf APIs on mobile backends.
- You have service and method names from docs, mobile apps, JS bundles, reflection output or an operator-provided proto file.
- Only test endpoints and services in recorded scope. Mutations and messages that change state need approval. Keep messages small and read-only unless a write is approved.

## What the sandbox can and cannot do
- **No gRPC client ships in the sandbox image.** There is no protoc compiler, reflection client or gRPC CLI. The sandbox has `curl`, `python3` and `jq`.
- `http_request` sends ordinary HTTP/1.1 requests and is not an HTTP/2 or bidirectional-stream client. It can send a gRPC-Web unary request if the server accepts gRPC-Web over HTTP/1.1 with `Content-Type: application/grpc-web-text` or `application/grpc-web+proto`. Those are POST requests with a body and need the `http-write` approval.
- Native gRPC over HTTP/2 needs a client that frames HTTP/2 and protobuf messages. If the image's `curl` supports HTTP/2, `terminal` or `python_exec` can send simple unary requests after the operator records `shell-network` approval. Sandbox network is off by default and the relay only reaches recorded host and port pairs.
- Server reflection is a bidirectional stream. You cannot enumerate it with `python3` standard library alone. Ask the operator to supply the proto files or reflection output, or use an approved external client outside Kaiken if the engagement allows it. Do not invent methods from a guess.
- Kaiken `kaiken_surface_import` accepts OpenAPI, GraphQL, robots and sitemap documents, not raw proto files. Track gRPC methods as manual notes or as surface entries only where Kaiken supports them.

## Understand the surface
- Record service and method names as `/package.Service/Method`. Map each unary method as its own entry and note streaming methods separately.
- Note transport security: TLS, mTLS client certificate, h2c cleartext or a proxy terminating TLS. Record where auth metadata is checked: at handshake, per call, or only by the client.
- List metadata headers the server reads: `authorization`, `cookie`, `x-api-key`, custom tenant or user headers. Header names are lowercase on HTTP/2.
- Check the status code semantics: `OK` is 0, `INVALID_ARGUMENT` 3, `NOT_FOUND` 5, `PERMISSION_DENIED` 7, `UNAUTHENTICATED` 16, `INTERNAL` 13, `UNAVAILABLE` 14. An error must not carry stack traces or internal file paths.

## Test steps and payload shapes
1. **Health check and method discovery.** If the proto is known, call the health method with an empty message:
```text
http_request(method="POST", url="{target_url}/grpc.health.v1.Health/Check", headers={"Content-Type": "application/grpc-web-text", "X-Grpc-Web": "1"}, body="AAAAAAA=")
```
   Expected safe result: the route returns a gRPC-Web frame or a 404/415 if gRPC-Web is not enabled. A `grpc-status` header appears in response headers or trailers. A 200 with `grpc-status: 16` or `7` is an authentication or authorization result, not proof of access.
2. **Build a small protobuf frame.** A gRPC message is a 1-byte compression flag, a 4-byte big-endian length and protobuf bytes. Use Python standard library to frame a simple field without external libraries:
```python
import base64, struct


def grpc_web_text(message: bytes) -> str:
    return base64.b64encode(b"\x00" + struct.pack(">I", len(message)) + message).decode()


# protobuf field 1, varint value 1: tag 0x08, value 0x01
print(grpc_web_text(b"\x08\x01"))
```
   Expected result: a base64 body you can send with `http_request`. Replace the bytes with the fields your proto documents; do not guess field numbers in production.
3. **Authorization and object IDOR.** With an approved request, change a protobuf id field from your own test object to the other test account's object id (use the field number from the proto). Expected safe result: `PERMISSION_DENIED` (7) or `NOT_FOUND` (5) with no object fields in the response. Vulnerable result: the other test account's message fields appear in the decoded response. Decode the response body by stripping the 5-byte frame header and base64-decoding; parse fields with your proto knowledge.
4. **Missing or weak auth metadata.** Call the same method with no `authorization` metadata, an expired token, another test user's token and a token with the wrong audience. Expected safe result: `UNAUTHENTICATED` (16) or `PERMISSION_DENIED` (7). Vulnerable result: data or an action succeeds with a missing or wrong identity.
5. **Reflection exposure.** If the operator provides a working reflection client or output, check whether `grpc.reflection.v1alpha.ServerReflection` or `grpc.reflection.v1.ServerReflection` lists services to unauthenticated callers. Reflection listing is a lead and can expose internal method names; it is not proof of data access without a call that reaches protected fields.
6. **Streaming and cancellation.** Streaming methods need a real HTTP/2 client. Check with operator-provided tools whether server-streaming endpoints enforce the same auth on every stream and whether cancellation or disconnect leaves state. Do not attempt resource-exhaustion streams.
7. **Error leakage.** Send a malformed frame or an invalid field type and inspect `grpc-status` and `grpc-message`. Expected safe result: a generic client error without internals. Vulnerable result: stack traces, SQL, file paths or internal service names in the message or trailing metadata.
8. **gRPC-Web vs native gRPC.** Check whether the proxy exposes methods over plaintext h2c or gRPC-Web that are supposed to require mTLS or HTTP/2 TLS. Expected safe result: transport policy matches the deployment. A changed transport is a lead until a protected method responds.

## Proof rule
- Show the exact service, method, proto field, metadata and framed request, and a decoded response containing data or an action from an identity, tenant or object you should not reach. Pair it with a control call as the rightful test account and a clean unauthorized call that fails.
- A reflection listing, a reachable health endpoint, a successful HTTP/2 connection or a version banner is a lead, not proof.
- Record the `grpc-status`, `grpc-message`, response headers or trailers, request id where Kaiken logged the request, and the decoded object fields with secrets redacted.
- For error leakage, show internal information that matters and label it information disclosure, not RCE.

## False positive check
- The response is only an error frame with `UNAUTHENTICATED` or `PERMISSION_DENIED`; the HTTP status 200 on a gRPC error is normal protocol behavior.
- The method returned empty fields or default values from your own test account.
- The gRPC-Web request was rejected by a proxy with an HTML error page that is not gRPC framing.
- Reflection listed a service that is disabled or returns `UNIMPLEMENTED` (12).
- The decoded bytes are not the expected proto field; a guessing error produced noise, not data.
- The token belonged to the same test account or audience under a documented alias.

## Limitations
- Native HTTP/2 gRPC probing needs an external client or a curl build with HTTP/2; the sandbox does not ship a gRPC CLI or protoc. Full reflection enumeration and streaming tests may be impossible inside the sandbox.
- `http_request` is HTTP/1.1 only. Use it only for gRPC-Web over HTTP/1.1 when the server supports that transport.
- `http_request` refuses hop-by-hop headers such as `TE` and `Connection`. Trailers are not always captured by ordinary HTTP tools; use curl or operator output when trailer metadata matters.
- Do not install packages from untrusted indexes. Any external client use outside Kaiken must respect recorded scope and approvals.

## Retest property
- Every method checks transport policy, authentication metadata and object ownership on the server, rejects missing or wrong-audience tokens, limits reflection to authorized callers where required, and returns generic errors. The old call returns `PERMISSION_DENIED`, `NOT_FOUND` or `UNAUTHENTICATED` while the rightful test account still succeeds.

## Reporting notes
- Include the service and method, proto field numbers used, transport, metadata headers with tokens masked, `grpc-status` and `grpc-message`, decoded response excerpt and request ids.
- State clearly which steps used gRPC-Web, native HTTP/2 through curl, or operator-provided output, and what could not be executed in the sandbox.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for approved gRPC-Web unary calls, `http_body` (MCP: `kaiken_http_body`) to inspect a stored response, `http_diff` (MCP: `kaiken_http_diff`), `http_history` (MCP: `kaiken_http_history`), `python_exec` and `terminal` (MCP: `kaiken_sandbox`) for protobuf framing and curl, `load_skill`.
- Ready call: `python_exec("import base64,struct; print(base64.b64encode(b'\\x00'+struct.pack('>I',2)+b'\\x08\\x01').decode())")`; then after approval `http_request(method="POST", url="{target_url}/pkg.Service/Method", headers={"Content-Type": "application/grpc-web-text", "X-Grpc-Web": "1"}, body="AAAAAAIIAQ==", hypothesis_id="H-1")`.
- Approval: read-only GET requests need no approval. Any gRPC call with a body, method override or write needs the `http-write` approval; active tests need a hypothesis approval; sandbox HTTP/2 or curl traffic needs `shell-network` approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- gRPC security guide: https://grpc.io/docs/guides/security/
- gRPC reflection: https://grpc.io/docs/guides/reflection/
- gRPC status codes: https://grpc.io/docs/guides/status-codes/
- Protocol Buffers documentation: https://protobuf.dev/
- RFC 9113, HTTP/2: https://www.rfc-editor.org/rfc/rfc9113.html
