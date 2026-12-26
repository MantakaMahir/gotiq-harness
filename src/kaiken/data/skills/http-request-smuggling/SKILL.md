---
name: http-request-smuggling
description: "Load when a target runs behind a CDN or reverse proxy and may disagree with the back end on request boundaries, length, transfer encoding or HTTP/2 downgrade."
---

# HTTP request smuggling

## When to use
- A CDN, load balancer or reverse proxy fronts an HTTP server and the two hops may parse `Content-Length`, `Transfer-Encoding` or HTTP/2 headers differently.
- The stack mixes HTTP/1.1 front ends and back ends, or a front end downgrades HTTP/2 requests to HTTP/1.1.
- Smuggling probes can affect other users and poison shared caches. Use them only on an authorized isolated lab or with explicit written approval for a dedicated test path and a dedicated test host or session.
- Do not run smuggling probes against shared production connections where real users are active. Stop at the first confirmed desync and record it.

## What Kaiken tools can and cannot send
- `http_request` refuses hop-by-hop and framing headers: `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer` and `Expect`. It also builds a normal request and may not preserve the exact raw bytes needed for a framing test. It is useful for baselines and normal controls, not for the raw probe itself.
- Raw byte probes need a socket script through `python_exec` or `terminal` in the sandbox. The sandbox network is off until the operator records the `shell-network` approval, and the relay only opens recorded host and port pairs and counts each connection toward the request budget.
- A raw probe is an active test. Record a hypothesis with risk `active` and get its approval first. Never self-approve.

## Detection classes
- **CL.TE:** the front end uses `Content-Length`, the back end uses `Transfer-Encoding: chunked`. A body that looks complete to the front end is under-read by the back end and the remainder becomes the start of the next request.
- **TE.CL:** the front end uses `Transfer-Encoding`, the back end uses `Content-Length`.
- **TE obfuscation:** malformed spellings, duplicate headers, whitespace, casing or unusual parameters that one hop accepts and the other ignores or rejects differently.
- **H2.CL and H2.TE:** an HTTP/2 front end downgrades to HTTP/1.1 and forwards a `content-length` or transfer-encoding header that creates a framing conflict. Also test forbidden `connection` and hop-by-hop headers across the downgrade.
- **CL.0:** a back end ignores `Content-Length` on a particular route or method, so the body is interpreted as a new request.
- **Response queue desync:** the front end pairs responses with requests differently from the back end, so a later user receives another user's response.

## Safe probing method
1. Record the front-end and back-end behaviour with plain `http_request` baselines first: normal GET, normal POST with a small body, an unknown path and a path that returns a distinct status or marker.
2. For a time or queue probe, use an isolated path on the authorized test host and a unique harmless marker such as `kaiken-smuggle-<random>`. Do not point a smuggled request at a path that changes state.
3. Use one fresh connection per probe. Set short socket timeouts. Do not reuse a shared keep-alive connection.
4. Run a **pipelining control** first on a clean connection with no ambiguous headers: send two ordinary pipelined requests (for example two GETs with distinct markers) and confirm the server answers them in order with the expected two responses. Ordinary HTTP/1.1 pipelining behaves this way and is not a desync.
5. Then send the ambiguous framing request on a fresh connection. Observe what happens on a **separate, fresh connection** to the same test path, and what happens on the same connection only as supporting detail.
6. For HTTP/2 downgrade tests, compare an HTTP/2 request carrying a conflicting or forbidden header with the HTTP/1.1 control, and check whether a separate HTTP/1.1 connection sees the smuggled effect. Use only the sandbox `python3` standard library or an approved raw client; `http_request` cannot send HTTP/2 or hop-by-hop headers.

Raw probe shape for an isolated HTTP/1.1 test host. Adjust the request only for the hop pair you are testing and keep the smuggled prefix harmless:

```python
import socket, time

HOST, PORT = "127.0.0.1", 8080  # recorded scope host and port only
MARK = b"kaiken-smuggle-check"


def exchange(payload, wait=0.4):
    sock = socket.create_connection((HOST, PORT), timeout=4)
    sock.sendall(payload)
    time.sleep(wait)
    sock.settimeout(1.5)
    chunks = []
    try:
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    except socket.timeout:
        pass
    sock.close()
    return b"".join(chunks)


# Pipelining control: two plain requests on one clean connection.
pipeline = (
    b"GET /?a=1 HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\nConnection: keep-alive\r\n\r\n"
    b"GET /?b=2 HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\nConnection: close\r\n\r\n"
)
print(exchange(pipeline).decode("latin-1", "replace")[:1200])

# Ambiguous framing probe: front end Content-Length, back end chunked.
# Keep Content-Length equal to the bytes before the smuggled prefix.
prefix = b"0\r\n\r\nGET /?marker=" + MARK + b" HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n\r\n"
probe = (
    b"POST /?probe=1 HTTP/1.1\r\nHost: "
    + HOST.encode()
    + b"\r\nContent-Length: "
    + str(len(prefix)).encode()
    + b"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    + prefix
)
print(exchange(probe).decode("latin-1", "replace")[:1200])

# Separate fresh connection: look for the marker or a delayed or wrong response.
fresh = exchange(
    b"GET /?fresh=1 HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\nConnection: close\r\n\r\n"
)
print(fresh.decode("latin-1", "replace")[:1200])
```

- Expected result of a clean test: both pipelining control responses arrive in order, and the fresh connection after the ambiguous probe returns the normal response for `/?fresh=1` with no unexpected marker, delay or cross-response. The ambiguous request is rejected or normalized, or behaves the same as the control.
- Expected result of a real desync on an isolated lab: a separate fresh connection is affected, for example it receives the smuggled marker, the wrong response or a bounded delay that matches the smuggled path while the clean control does not.
- The snippet is a shape, not a promise. `MARK` and target addresses must come from your recorded scope and test session.

## Proof rule
- Do not accept ordinary HTTP/1.1 pipelining as proof, even if one connection returns the smuggled response. Ordinary HTTP/1.1 pipelining on one connection does exactly that. Do not report pipelining as smuggling.
- Accept only a demonstrated framing or queue effect that meets all of these:
  1. **Effect on a separate connection**, for example a fresh connection after the probe receives a smuggled marker, a wrong response or a bounded delay that the clean connection does not produce; or
  2. **HTTP/2 downgrade differential**, where an HTTP/2 request that carries a forbidden or conflicting header produces a different result on the back end or a separate HTTP/1.1 connection than the matching HTTP/1.1 control; and
  3. **A pipelining control** on a clean connection with the same request count and no ambiguous headers shows normal in-order responses and no cross-connection effect.
- Repeat the distinguishing request on a clean connection to rule out network noise. Capture the raw request bytes, hop headers, timestamps, response status and body excerpt, and request ids where Kaiken logged the connection.
- A proxy 400, a WAF 403, a client timeout alone or a changed status on the same connection is not proof.

## False positive check
- Ordinary HTTP/1.1 pipelining or keep-alive response ordering on one connection.
- A timeout or slow response from load, rate limiting or network jitter; repeat on clean connections and compare timings.
- The front end rejects the malformed request and the back end never sees it.
- The `connection` or `upgrade` header is stripped by a proxy, or the server normalizes duplicate headers.
- A CDN or cache returns a stale or shared response that is unrelated to request ordering. Use a unique test path and repeat.
- HTTP/2 multiplexing reorders responses by stream id; that is normal HTTP/2, not smuggling.
- The front end and back end use the same parser and consistently reject the ambiguous framing.

## Retest property
- The front end and back end agree on message boundaries, reject ambiguous `Content-Length` and `Transfer-Encoding` combinations, normalize or reject hop-by-hop headers across HTTP/2 downgrades, and the old raw probe no longer produces an effect on a separate connection. The pipelining control and normal traffic still work.

## Reporting notes
- Identify the hop pair, front-end and back-end parser behaviour, probe class, exact raw bytes, timestamps, request ids and the cleanup done. State the test host or path used and whether any shared cache or connection could have been affected.
- Do not include a reusable smuggling payload for a live production target.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for baselines and controls, `http_history` (MCP: `kaiken_http_history`) and `http_diff` (MCP: `kaiken_http_diff`) for recorded comparisons, `python_exec` or `terminal` (MCP: `kaiken_sandbox`) for raw socket probes after approval, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/?a=1")` for the baseline; then after approvals `python_exec("...socket probe...")` with only recorded scope host and port.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active raw tests need an approved active hypothesis (or an active-tests grant); sandbox sockets also need the `shell-network` approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` or `kaiken approve shell-network --reason "why" --by NAME`.

## Sources
- RFC 9112, HTTP/1.1 Message Syntax and Routing: https://www.rfc-editor.org/rfc/rfc9112.html
- RFC 9113, HTTP/2: https://www.rfc-editor.org/rfc/rfc9113.html
- CWE-444, Inconsistent Interpretation of HTTP Requests: https://cwe.mitre.org/data/definitions/444.html
- PortSwigger Web Security Academy, HTTP request smuggling: https://portswigger.net/web-security/request-smuggling
