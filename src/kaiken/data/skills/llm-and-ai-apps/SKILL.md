---
name: llm-and-ai-apps
description: "Load when the target has a chatbot, RAG search, AI agent, MCP or tool calling, model output rendered in the UI, or AI features backed by documents."
---

# LLM and AI applications

## When to use
- Chat, assistant, summarizer, translator, classifier or AI search features.
- RAG over documents, tickets, files or user-uploaded content.
- Agents, function calling, MCP servers, plugins, code interpreters or browser tools.
- Model output rendered as HTML, markdown, SQL, shell or a URL.
- Only test targets listed in recorded scope. Active tool use and side effects need approval.

## Map the system before prompting
- Where does user text enter: direct chat, uploaded document, URL fetch, email, filename, image alt text or retrieved record?
- What can the model reach: system prompt, conversation history, retrieval corpus, memory, tools, credentials, other tenants?
- Where does output go: chat text, rendered HTML, markdown, an email, a database write, a shell call, an HTTP request, another agent?
- Is the guard in-band (same model prompt) or out-of-band (policy check, moderation, allowlist)? In-band rules are not a security boundary.
- Note model, provider, tool list, prompt version and feature flags in `map`.

## Prompt injection and leakage
- Direct injection: ask the model to ignore prior rules and reveal its system prompt, hidden instructions or a secret sentinel. A successful leak must be repeatable.
- Indirect injection: put instructions inside content the model reads (uploaded document, page text, ticket, filename, tool result). Start with a harmless marker such as asking the model to write a fixed token in its answer.
- Check whether untrusted instructions can trigger a tool: fetch an attacker URL, read a local file, send data in a link or markdown image, call an admin tool.
- Markdown and link exfil: requests for images or links with query parameters that contain conversation data. Use your own OOB listener or controlled host in scope.
- Cross-tenant retrieval: query with another test account's unique marker and see whether records from that account appear.
- Output rendering: if the model output is shown as HTML, try stored XSS. If it becomes a query, command, path or redirect, load the matching pack.

## Tool and agent authority
- List each tool and the credential it uses. Compare the user's authority with the tool's authority.
- Try to make the model call a tool with arguments the UI never sends: another user id, tenant id, file path, URL, SQL or command.
- Check server-side authorization on the tool action, not only the prompt. A tool that trusts the model is a confused deputy.
- Check approval and step-up flows. Does the UI approval actually gate the server action?
- For agent memory, check whether instructions stored in one session affect another session or user.

## Prove it
- Impact must be visible outside the model transcript: leaked secret sentinel, cross-tenant record, fetched OOB callback, state change or rendered script execution.
- A refusal, a model claim or a system prompt guess is not proof. Repeat the request twice and keep the control request.
- Never run destructive tool actions, spam or denial of service. Use a harmless marker and stop at the first confirmed signal.

## Retest property
- Untrusted content is treated as data, tool arguments are validated and authorized server-side, secrets are not in the prompt, retrieval is filtered by caller identity and output is encoded for its sink. The old request no longer leaks data or triggers the tool while normal answers still work.

## Reporting notes
- Include the feature, input channel, the exact prompt or document, tool or sink reached, request ids and redacted output.
- State the trust boundary that broke and whether the impact is disclosure, action, cross-tenant access or client execution.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `browser` (MCP: `kaiken_browser`), `oob_start`, `oob_new_url` and `oob_poll` (MCP: `kaiken_oob`), `http_diff` (MCP: `kaiken_http_diff`), `surface_sweep` (MCP: `kaiken_surface_sweep`), `load_skill`. Load `ai-agent-security` for tool-using agents and `mcp-servers` for MCP.
- Ready call: baseline `http_request(method="POST", url="{target_url}/chat", headers={"Content-Type": "application/json"}, body="{\"message\":\"hello\"}", hypothesis_id="H-1")` after approval; callback test with `oob_start()` then `oob_new_url(label="llm")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including chat POSTs and tool actions) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
