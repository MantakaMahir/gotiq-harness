---
name: graphql-and-websockets
description: "Load when a target exposes GraphQL, subscriptions, WebSockets or real-time channels."
---

# GraphQL and WebSockets

## When to use
- A `/graphql`, `/api/graphql` or similar endpoint.
- A WebSocket, socket.io, SignalR or Phoenix Channels endpoint.
- The app has live dashboards, chat, notifications or collaborative state.
- Only test targets in recorded scope. Mutations and write actions need recorded approval.

## GraphQL: understand the surface
- Try the introspection query when allowed. Record types, queries, mutations, subscriptions and field arguments.
- If introspection is disabled, use schema errors, suggestions, field guessing from the client app and persisted query names from scripts.
- Map each query and mutation as its own entry: arguments, returned fields, expected role, tenant and object owner.
- Look for node or global-id lookups, admin fields, hidden or deprecated fields, `__typename` differences between roles and older field names.

## GraphQL: high-value probes
- Call each read query with no token, a normal test user and a second user's object id. Compare returned fields and objects.
- Test `node(id)` or global-id IDOR by decoding a known id, changing the id or type and calling again.
- Request fields the UI does not show: emails, roles, tokens, internal notes, total counts and admin-only objects.
- Try aliases or batched operations for rate-limit and authorization gaps when the server allows them. Do not run denial-of-service probes.
- Check mutations for field-level authorization and mass assignment: accept a role, owner, price or status field the UI does not send.
- Inspect errors for resolver names, stack traces, SQL or internal paths.

## WebSockets: understand the surface
- Find the handshake URL, subprotocol, auth mechanism and message schema from scripts.
- Check whether auth happens at handshake, on every message, or only in the browser client.
- Note channels, rooms, namespaces, topics and server events. Note what user or tenant identifier each message trusts.

## WebSockets: high-value probes
- Cross-site WebSocket hijacking: connect from another origin with a valid session cookie and check whether the server accepts it. The browser Origin header matters.
- Connect without auth, with an expired token, or with another user's room or channel id.
- Subscribe to a channel you should not see and wait for another test user's event, using accounts you own.
- Tamper with message fields: sender id, room id, role, target user. Confirm server-side authorization, not client rendering.
- Check whether disconnect, logout or role change revokes an open socket.
- Keep message volume small. Do not flood or stress the service.

## Prove it
- Show data or an action from an identity, tenant or object you should not reach, using two test accounts you own.
- For CSWSH, show the cross-origin socket received private data or accepted a write with the victim test user's session.
- A schema listing a field is not proof that it is exposed without authorization. Send the query and capture the response.
- For subscriptions, log the event received on the wrong account with timestamps and redact secrets.

## Retest property
- Every field, object, mutation, room and event checks identity and ownership on the server, including alongside batching and alternate transports. The old cross-user request fails while the owner's request works.

## Reporting notes
- Include the exact operation, variables, headers, account roles and redacted response excerpt.
- Note whether the issue is introspection exposure, field-level leak, broken object authorization, mass assignment or transport auth.
