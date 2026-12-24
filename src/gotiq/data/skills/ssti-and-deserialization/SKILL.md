---
name: ssti-and-deserialization
description: "Load when input reaches templates, PDF or email renderers, view state, cookies or serialized objects."
---

# Template injection and unsafe deserialization

## When to use
- Input is rendered into HTML, emails, PDFs, invoices, previews or error pages.
- Cookies, hidden fields, view state, session blobs or API parameters look base64 or binary encoded.
- The app uses Java, PHP, Python, Ruby, .NET or Node serialization.
- Command execution is active testing. Ask for approval before any payload beyond harmless arithmetic or a callback.

## Server-side template injection
- Send a harmless arithmetic probe unique to an engine: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `*{7*7}` in the input and search the response for `49`.
- Compare against a control value to rule out normal reflection. Check HTML, JSON, headers, generated files and email previews, not only the main body.
- Fingerprint the engine from errors, rendered output and framework headers. Keep probes minimal: multiplication, string concatenation, configuration lookups.
- Blind cases: use an out-of-band URL and check callbacks with the OOB listener.
- Escalation to file read or command execution needs recorded approval. Prove one controlled read or callback, never a destructive command.
- Common targets: Jinja2, Twig, Freemarker, Velocity, Spring/Thymeleaf, ERB, Mako, Smarty and Node template engines.

## Unsafe deserialization
- Find what the client sends back: session cookies, remember-me tokens, view state, signed forms, cached objects, uploaded files, message queues and RPC bodies.
- Look at encoding and magic values: Java base64 `rO0AB`, PHP serialized `O:`, Python pickle, .NET view state or BinaryFormatter, Ruby Marshal, YAML tags.
- Decode a copy and inspect the object structure without executing anything. Note class names, versions and framework hints.
- Detection without harm: a benign callback or a small controlled sleep using the OOB listener, or an error string that identifies the deserializer. Get approval before gadget chains or execution attempts.
- Candidate entry points include API JSON or form endpoints that accept nested objects, import functions, template and report builders, cache cookies and uploads with metadata.

## Prove it
- For template injection, show the arithmetic evaluation or the read-only config lookup response with the exact input, output and control request.
- For deserialization, show a controlled callback arriving at your listener or a harmless file read. A stack trace that mentions a class is a lead, not proof of execution.
- Keep a control request with the same shape to prove the change came from your input.
- Mark evidence redacted and remove tokens, secrets and personal data.

## Retest property
- User input is treated as data, not template source. Untrusted serialized input is rejected, signed or restricted to a safe type allowlist. The old payload no longer evaluates or triggers the callback while normal rendering still works.

## Reporting notes
- Record the parameter or container, engine or library, probe, output and impact. Include the approval reference for any active execution probe.
- Avoid destructive payloads and note anything you wrote or changed.
