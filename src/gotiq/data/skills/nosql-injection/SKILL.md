---
name: nosql-injection
description: "Load when the target uses MongoDB, Mongoose, CouchDB, Redis, Elasticsearch, DynamoDB or accepts JSON objects in filters, logins or search."
---

# NoSQL injection

## When to use
- Login forms, search, filters, sort, lookup or reset endpoints on a NoSQL backend.
- JSON request bodies that may be passed straight into a query filter.
- GraphQL resolvers with filter or input objects.
- Only test targets in recorded scope. Read-only probes first; writes need approval.

## Find the query shape
- Identify the store: MongoDB or Mongoose, CouchDB, Redis, Elasticsearch, DynamoDB, Cassandra, Neo4j.
- Send a string value and a JSON object value to the same parameter. Compare responses; a type error or changed status means the object reached the parser.
- Try bracket notation on form encoding: `username[$ne]=x`, `password[$gt]=`. Also try nested JSON keys and URL-encoded JSON.
- Look for framework hints in errors, headers and client bundles (Express, NestJS, Fastify, Django with MongoEngine, PHP with MongoDB driver).

## MongoDB and Mongoose probes
- Operator injection on login: `{"username": {"$ne": null}, "password": {"$ne": null}}`, `{"$gt": ""}`, `{"$regex": "^a"}`.
- Regex oracle: `{"username": "admin", "password": {"$regex": "^a"}}` then extend the pattern character by character to test blind extraction. Keep the number of probes small and stop once the pattern is established.
- `$where` and `$function` server-side JavaScript: test only when other operators are accepted and a timing or boolean difference is visible. Avoid heavy execution.
- Array and nested object shapes: `{"status": {"$in": ["active"]}}`, `{"$or": [{...}]}`, duplicate key precedence.
- Mongoose: check whether query filters use user objects directly or cast them. Look for `strict: false`, `lean()`, raw `find()` and `aggregate()` with user-supplied stages.
- NoSQL injection is often an authentication bypass. Prove it by reaching a protected response with a known test account, not just a different error string.

## Other stores
- Redis: injection through key names or Lua scripts; check command separators and key scope.
- Elasticsearch: query_string or script injection; try harmless query clauses and check for error disclosure.
- Cypher or CQL: string-built queries, `MATCH` injection and comment handling.
- DynamoDB: expression attribute injection and filter expression tampering.

## Prove it
- Show a control request with a normal string that fails and a probe that returns another test account, more records than allowed or a successful login for an account you own.
- Keep request ids for both the probe and the control. Redact passwords, tokens and personal data.
- A timing difference or error message alone is a lead, not proof.

## Retest property
- User input is cast to a scalar type, operators are rejected or encoded, and queries are built with typed filters. The old probe fails while normal login and search still work.

## Reporting notes
- Name the endpoint, parameter, store and payload shape. State the impact: auth bypass, data disclosure, blind extraction or denial of service.
- Note probes that were skipped or stopped for safety.
