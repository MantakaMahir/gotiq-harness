---
name: graphql-and-websockets
description: "Load when a target exposes GraphQL, subscriptions, WebSockets, socket.io, SignalR or real-time channels."
---

# GraphQL and WebSockets

## When to use
- A `/graphql`, `/api/graphql` or similar endpoint with queries, mutations or subscriptions.
- A WebSocket, socket.io, SignalR or Phoenix Channels endpoint.
- The app has live dashboards, chat, notifications or collaborative state.
- Only test targets in recorded scope. Introspection is read-only information gathering; mutations and write actions need approval.

## Tool rules and approvals
- `http_request` treats any request with a body as state-changing for approval, even a read-only GraphQL query sent by POST. A POST query needs the `http-write` approval. The read-only fallback is a GET query string: `{target_url}/graphql?query=%7B__typename%7D` with no body.
- Test inputs such as SQL metacharacters, traversal forms or obvious injection markers in the URL can also need an approved hypothesis whose target fits the URL, or an active-tests grant. Never self-approve.
- Use `websocket` (MCP: `kaiken_websocket`) for WebSocket sessions. `http_request` refuses the `Upgrade` header and is not a WebSocket client. `websocket` actions are `connect`, `send`, `receive` and `close`; sending needs `http-write`, test-like messages need an active-tests grant, and scope, budget and masked logging apply. Close every session when finished.
- GraphQL over WebSocket or SSE subscriptions need an approved active hypothesis and the `websocket` tool for the socket transport.

## GraphQL: understand the surface
- Try a harmless GET first:
```text
http_request(method="GET", url="{target_url}/graphql?query=%7B__typename%7D")
```
- Expected result: JSON with `data.__typename`, or an error that reveals whether GET queries are accepted. If GET is supported, run read-only queries this way without a body.
- When POST is approved, send the introspection query with `http-write`:
```json
{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { name kind fields { name args { name } type { name kind ofType { name kind } } } } } }"}
```
- Expected result: `data.__schema` with types, fields and arguments. If introspection is disabled, use error suggestions (`Did you mean ...`), schema text from the client bundle, `js_routes`, and fetched SDL passed to `kaiken_surface_import` as a document. Do not treat a schema listing as proof that a field is reachable.
- Map each query and mutation as its own surface entry: arguments, returned fields, expected role, tenant and owner. Look for `node(id)`, global-id lookups, admin fields, hidden or deprecated fields, `__typename` differences between roles and older field names.

## GraphQL: high-value probes
1. **Field-level authorization.** Call a read query with no token, a normal test user and a second test user's object id. Compare returned fields, not only status. Expected safe result: 401 or 403, or fields omitted per role. Vulnerable result: another user's email, role, token, internal note or object appears in `data`.
2. **Node or global-id IDOR.** Decode a known global id, change its id or type and call `node(id: "...")` again. Expected safe result: null or a denial that does not reveal the object. Vulnerable result: the other test account's object is returned.
3. **Hidden or over-returned fields.** Request fields the UI does not show: `email`, `role`, `isAdmin`, `internalNotes`, `totalCount`, `apiKey` and admin-only objects. Expected safe result: field authorization rejects or masks them. Do not paste real values into notes.
4. **Aliases and batching.** Repeat one read query with different aliases in one operation, or send a small batch array of read queries, to test rate-limit and per-object authorization gaps. Keep the operation small and read-only; do not run denial-of-service or deep nesting probes.
5. **Mutation field binding.** With approval on your own test account, send one protected field in an input object such as `role`, `ownerId`, `price` or `status` that the UI never sends, then read the object back. Expected safe result: ignored or rejected. Vulnerable result: the value persisted and changed access or price.
6. **Errors.** Inspect resolver errors for stack traces, SQL, internal paths or suggestions. Error text alone is a lead; prove the data or action.

## WebSockets: understand the surface
- Find the handshake URL, subprotocol, cookie or token auth mechanism and message schema from scripts or API docs. `js_routes` and `crawl_site` can help find them; they are hints only.
- Note channels, rooms, namespaces, topics and server events. Note what user, tenant or room identifier each message trusts.
- Check whether auth happens at the handshake, on every message or only in the browser client.

## WebSockets: high-value probes
1. **Cross-site WebSocket hijacking (CSWSH).** Connect with a foreign `Origin` header and the victim test session cookie or token through `websocket`:
```text
websocket(action="connect", url="wss://{target_host}/ws", headers={"Origin": "https://attacker.example", "Cookie": "session=..."})
```
   Expected safe result: the server rejects the handshake with 403 or closes the socket without sending private data. Vulnerable result: a cross-origin socket receives private data or accepts a write with the victim test user's session.
   For a browser proof, serve the attack page from an in-scope controlled origin or from the loopback callback listener while it runs (`oob_start`, then a custom `text/html` reply via `reply_content_type` and `reply_body`), and open it with `browser`. The browser allows the run's own loopback callback port and blocks other out-of-scope origins. SameSite cookie rules may stop the cookie from being sent; record that condition honestly. The `browser` proxy blocks out-of-scope WebSocket destinations.
2. **Unauthenticated or wrong-token connect.** Connect with no token, an expired token and another test user's room or channel id. Expected safe result: refusal or no private events. Vulnerable result: another test account's event content arrives.
3. **Subscription authorization.** Subscribe to a channel you should not see, then trigger an event from the other test account you own. Expected safe result: no event or an error. Vulnerable result: the event payload arrives with timestamps and can be logged and redacted.
4. **Message tampering.** Change sender id, room id, role or target user in a message and observe the server response. Confirm the server enforces authorization, not only client rendering. Use small message volume; never flood or stress the service.
5. **Session lifetime.** Check whether logout, disconnect or a role change revokes an open socket.

## Proof rule
- GraphQL proof: show the exact operation, variables and headers, and a recorded response from an identity, tenant or object you should not reach, with a control request from the rightful account or clean session that differs.
- A schema field listing is not proof of exposure without authorization. Send the query and capture the response.
- Mutation proof needs a before read, the write request, an after read and a control write without the extra field or as a permitted role. Approval references and request ids belong in evidence.
- WebSocket proof: show a cross-origin or wrong-identity socket receiving private data or an accepted write with the victim test user's session, compared with a same-origin or clean control. A successful upgrade or an open port is only a lead.

## False positive check
- The returned data belongs to your own test account or is intended to be public.
- A GraphQL 200 response contains only an `errors` array and no sensitive `data`.
- A schema or introspection result lists a field that is never resolvable or is always denied.
- WebSocket events come from your own test client or the control account.
- The browser callback came from your own test page or preview fetch.
- The socket was accepted but no private data arrived and no write was authorized.
- An expired token works only because the server clock differs; verify timestamps before claiming a finding.

## Retest property
- Every field, object, mutation, room and event checks identity and ownership on the server, including across batching and alternate transports. Cross-origin WebSocket handshakes and unauthenticated subscriptions fail. The old cross-user request fails while the owner's request still works.

## Reporting notes
- Include the exact operation, variables, headers, account roles, request or message ids and a redacted response excerpt. Note whether the issue is introspection exposure, field-level leak, broken object authorization, mass assignment or transport auth.
- For WebSocket findings, record handshake URL, subprotocol, Origin header, cookie source, message sequence and cleanup (socket closed).

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_replay` (MCP: `kaiken_http_replay`), `http_diff` (MCP: `kaiken_http_diff`), `websocket` (MCP: `kaiken_websocket`), `browser` (MCP: `kaiken_browser`), `oob_start` (MCP: `kaiken_oob`), `js_routes` (MCP: `kaiken_js_routes`), `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/graphql?query=%7B__typename%7D")`; for an approved socket `websocket(action="connect", url="wss://{target_host}/ws", headers={"Origin": "https://attacker.example"})` then `websocket(action="receive", session="main")` and `websocket(action="close", session="main")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including a POST GraphQL query) needs the `http-write` approval; active tests need a hypothesis approval; WebSocket sends need `http-write` and test-like messages need an active-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- GraphQL specification: https://spec.graphql.org/
- OWASP GraphQL Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html
- RFC 6455, The WebSocket Protocol: https://www.rfc-editor.org/rfc/rfc6455.html
- PortSwigger Web Security Academy, WebSocket attacks: https://portswigger.net/web-security/websockets
