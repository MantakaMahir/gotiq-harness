# Skill coverage map

Last updated: 2026-12-26.

Kaiken has 56 built-in skill packs. During the methodology review we read the public Strix skills, the Shannon prompt set and the
PentestGPT Supervisor/Executor design in the local evaluation checkouts. This
file maps those source topics to the Kaiken pack that carries the method. The
`fix-verification` pack is adapted from Strix. See
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

The map shows which pack carries a topic, not how deep the coverage is. A pack
listed as a second source for a tool may only name the tool's limits and place
in the workflow.

## Strix skill topics

| Strix source | Kaiken pack(s) |
|---|---|
| `analysis/counterevidence.md` | `counterevidence-and-severity` |
| `analysis/fix_verification.md` | `fix-verification` |
| `analysis/severity_calibration.md` | `counterevidence-and-severity` |
| `analysis/source_aware_discovery.md` | `source-audit-playbook`, `framework-deep-dives` |
| `cloud/aws.md` | `cloud-providers` |
| `cloud/azure.md` | `cloud-providers` |
| `cloud/gcp.md` | `cloud-providers` |
| `cloud/kubernetes.md` | `kubernetes-and-containers` |
| `coordination/root_agent.md` | `source-audit-playbook`, `planner-executor-discipline` |
| `coordination/source_aware_whitebox.md` | `source-audit-playbook` |
| `custom/api_spec_testing.md` | `api-surface-testing`, `api-security` |
| `custom/dependency_cve_scanning.md` | `supply-chain-and-ci` |
| `custom/npx_confusion.md` | `supply-chain-and-ci` |
| `custom/source_aware_sast.md` | `source-audit-playbook`, `tooling-code-and-browser` |
| `frameworks/django.md` | `framework-deep-dives`, `source-audit-playbook` |
| `frameworks/fastapi.md` | `framework-deep-dives` |
| `frameworks/nestjs.md` | `framework-deep-dives` |
| `frameworks/nextjs.md` | `framework-deep-dives` |
| `frameworks/springboot.md` | `framework-deep-dives` |
| `protocols/graphql.md` | `graphql-and-websockets` |
| `protocols/oauth.md` | `oauth-sso-saml` |
| `reconnaissance/asset_discovery.md` | `recon-tooling`, `recon-and-attack-surface` |
| `reconnaissance/infrastructure_lifecycle.md` | `recon-tooling`, `subdomain-takeover` |
| `reconnaissance/internal_network.md` | `recon-tooling` |
| `scan_modes/quick.md` | `scan-strategies` |
| `scan_modes/standard.md` | `scan-strategies` |
| `scan_modes/deep.md` | `scan-strategies` |
| `scan_modes/diff.md` | `scan-strategies` |
| `technologies/active_directory.md` | `identity-platforms` |
| `technologies/auth0.md` | `identity-platforms` |
| `technologies/electron_desktop_apps.md` | `desktop-apps` |
| `technologies/firebase.md` | `identity-platforms` |
| `technologies/grafana_prometheus.md` | `observability-stacks` |
| `technologies/llm_applications.md` | `llm-and-ai-apps` |
| `technologies/supabase.md` | `identity-platforms` |
| `tooling/agent_browser.md` | `tooling-code-and-browser` |
| `tooling/ffuf.md` | `recon-tooling` |
| `tooling/httpx.md` | `recon-tooling` |
| `tooling/hurl.md` | `tooling-code-and-browser` |
| `tooling/hypothesis.md` | `tooling-code-and-browser` |
| `tooling/katana.md` | `recon-tooling` |
| `tooling/naabu.md` | `recon-tooling` |
| `tooling/nmap.md` | `recon-tooling` |
| `tooling/nuclei.md` | `recon-tooling` |
| `tooling/opengrep.md` | `tooling-code-and-browser`, `source-audit-playbook` |
| `tooling/python.md` | `tooling-code-and-browser` |
| `tooling/sqlmap.md` | `recon-tooling`, `sql-injection` |
| `tooling/subfinder.md` | `recon-tooling` |
| `vulnerabilities/agentic_system_security.md` | `llm-and-ai-apps` |
| `vulnerabilities/argument_injection.md` | `argument-and-parser-edge-cases`, `command-injection-rce` |
| `vulnerabilities/authentication_jwt.md` | `authentication-jwt` |
| `vulnerabilities/broken_function_level_authorization.md` | `access-control-idor` |
| `vulnerabilities/browser_security.md` | `browser-security` |
| `vulnerabilities/business_logic.md` | `business-logic-race` |
| `vulnerabilities/csrf.md` | `csrf` |
| `vulnerabilities/header_injection.md` | `header-injection`, `cache-host-header-redirect` |
| `vulnerabilities/http_request_smuggling.md` | `http-request-smuggling` |
| `vulnerabilities/idor.md` | `access-control-idor` |
| `vulnerabilities/information_disclosure.md` | `information-disclosure` |
| `vulnerabilities/insecure_deserialization.md` | `ssti-and-deserialization` |
| `vulnerabilities/insecure_file_uploads.md` | `file-upload-path-traversal` |
| `vulnerabilities/llm_prompt_injection.md` | `llm-and-ai-apps` |
| `vulnerabilities/mass_assignment.md` | `mass-assignment` |
| `vulnerabilities/nosql_injection.md` | `nosql-injection` |
| `vulnerabilities/open_redirect.md` | `cache-host-header-redirect` |
| `vulnerabilities/path_traversal_lfi_rfi.md` | `file-upload-path-traversal` |
| `vulnerabilities/prototype_pollution.md` | `prototype-pollution` |
| `vulnerabilities/query_language_injection.md` | `query-language-injection`, `ldap-and-xpath` |
| `vulnerabilities/race_conditions.md` | `business-logic-race` |
| `vulnerabilities/rce.md` | `command-injection-rce` |
| `vulnerabilities/semantic_confusion.md` | `argument-and-parser-edge-cases`, `browser-security` |
| `vulnerabilities/sql_injection.md` | `sql-injection` |
| `vulnerabilities/ssrf.md` | `ssrf` |
| `vulnerabilities/ssti.md` | `ssti-and-deserialization` |
| `vulnerabilities/subdomain_takeover.md` | `subdomain-takeover` |
| `vulnerabilities/weak_password_detection.md` | `authentication-jwt`, `passkeys` |
| `vulnerabilities/xss.md` | `xss` |
| `vulnerabilities/xxe.md` | `xxe` |

The Strix `README.md` is an index and maps to no single pack.

## Shannon prompt topics

| Shannon prompt area | Kaiken pack(s) |
|---|---|
| `pre-recon-code.txt`, `recon.txt`, `task-formation-*.txt` | `source-audit-playbook`, `recon-and-attack-surface` |
| `vuln-auth.txt` | `authentication-jwt`, `session-mfa-ato` |
| `vuln-authz.txt` | `access-control-idor`, `source-audit-playbook` |
| `vuln-injection.txt` | `sql-injection`, `command-injection-rce`, `xss`, `ssti-and-deserialization`, `file-upload-path-traversal` |
| `vuln-ssrf.txt` | `ssrf` |
| `vuln-xss.txt` | `xss`, `browser-security` |
| `sast-enrichment-*.txt` | `source-audit-playbook` |
| `exploit-auth.txt` | `exploit-chaining`, `authentication-jwt`, `session-mfa-ato` |
| `exploit-authz.txt` | `exploit-chaining`, `access-control-idor` |
| `exploit-injection.txt` | `exploit-chaining`, `sql-injection`, `command-injection-rce`, `ssti-and-deserialization` |
| `exploit-ssrf.txt` | `exploit-chaining`, `ssrf` |
| `exploit-xss.txt` | `exploit-chaining`, `xss`, `browser-security` |
| `exploit-miscellaneous.txt` | `exploit-chaining`, `argument-and-parser-edge-cases` |
| `validate-authentication.txt` | `exploit-chaining`, `authentication-jwt` |
| `report-executive.txt` | `counterevidence-and-severity`, `exploit-chaining`, `fix-verification` |

## PentestGPT design topics

| PentestGPT module or prompt contract | Kaiken pack(s) |
|---|---|
| Supervisor / Executor split, one evidence-backed task at a time | `planner-executor-discipline` |
| Plan validation, leases, retries, completion evidence | `planner-executor-discipline`, `source-audit-playbook` |
| Memory and trace receipts, no reliance on chat memory | `planner-executor-discipline`, `exploit-chaining` |
| Task formation and class boundaries | `source-audit-playbook`, `planner-executor-discipline` |

## Agent and MCP security packs

| Kaiken pack | Focus | Primary sources |
|---|---|---|
| `ai-agent-security` | Prompt injection, indirect injection through untrusted content, tool misuse and exfiltration, over-permissioned tools, approval and sandbox bypass | OWASP Top 10 for LLM Applications; OWASP Agentic AI Threats and Mitigations; OWASP Top 10 for Agentic Applications 2026 |
| `mcp-servers` | Tool poisoning, token passthrough, tools changing after approval, config swaps, tool name clashes, MCP supply chain | MCP Security Best Practices; MCP Authorization and Tools specifications; OWASP MCP Top 10 |

## Topic packs

| Kaiken pack | Focus | Primary sources |
|---|---|---|
| `clickjacking` | Frame embedding, `X-Frame-Options`, CSP `frame-ancestors`, overlay click proof | OWASP Clickjacking Defense Cheat Sheet; MDN X-Frame-Options; W3C CSP3 |
| `passkeys` | WebAuthn registration and assertions, challenge, origin and RP ID binding, sign count, recovery | W3C WebAuthn Level 2; FIDO Alliance passkeys; OWASP Authentication Cheat Sheet |
| `resource-exhaustion` | Bounded tests for missing rate limits, pagination and size limits, timeouts, regex cost | OWASP API4:2023; CWE-400; CWE-770; RFC 6585 |
| `cors` | Origin reflection, credentials, null origin, allowlist bypass, preflight and browser proof | WHATWG Fetch CORS protocol; MDN CORS; PortSwigger CORS |
| `saml` | SAML assertions, XSW, signature stripping, comment injection, audience, destination and replay | OASIS SAML 2.0 Core and Bindings; OWASP SAML Security Cheat Sheet |
| `grpc` | gRPC and gRPC-Web over HTTP/2, reflection, health, protobuf framing, status codes and honest tool limits | gRPC security, reflection and status docs; Protocol Buffers; RFC 9113 |
| `ldap-and-xpath` | LDAP filter injection, XPath injection and blind boolean extraction | OWASP LDAP and XPath Injection; RFC 4515; W3C XPath 3.1 |
| `header-injection` | CRLF injection, response splitting, Location and Set-Cookie injection, Host header poisoning | OWASP HTTP Response Splitting; CWE-113; RFC 9110 |
| `php-and-aspnet` | PHP source and debug exposure, wrappers, type juggling, ASP.NET ViewState, Event Validation and overposting | PHP manual Security; OWASP PHP Configuration Cheat Sheet; Microsoft ASP.NET security docs |
| `argument-and-parser-edge-cases` | Shell-free argument injection, option smuggling, parser and semantic confusion | OWASP WSTG parameter pollution; CWE-88; CWE-436; RFC 9110 |
| `query-language-injection` | JSONPath, OData, Lucene, Cypher and custom filter expressions | RFC 9535; OData conventions; OWASP Query Parameterization Cheat Sheet |
| `observability-stacks` | Grafana, Prometheus, Alertmanager and monitoring dashboards | Grafana, Prometheus and Alertmanager docs |
| `desktop-apps` | Electron and Tauri bridges, IPC, navigation, custom protocols and updates | Electron security checklist; Tauri security docs; OWASP Desktop App Security Cheat Sheet |

## Complete pack index

`access-control-idor`, `ai-agent-security`, `api-security`,
`api-surface-testing`, `argument-and-parser-edge-cases`,
`authentication-jwt`, `browser-security`, `business-logic-race`,
`cache-host-header-redirect`, `clickjacking`, `cloud-and-secrets`,
`cloud-providers`, `command-injection-rce`, `cors`,
`counterevidence-and-severity`, `csrf`, `desktop-apps`, `expert-methodology`,
`exploit-chaining`, `file-upload-path-traversal`, `fix-verification`,
`framework-deep-dives`, `graphql-and-websockets`, `grpc`, `header-injection`,
`http-request-smuggling`, `identity-platforms`, `information-disclosure`,
`kubernetes-and-containers`, `ldap-and-xpath`, `llm-and-ai-apps`,
`mass-assignment`, `mcp-servers`, `nosql-injection`, `oauth-sso-saml`,
`observability-stacks`, `passkeys`, `php-and-aspnet`,
`planner-executor-discipline`, `prototype-pollution`,
`query-language-injection`, `recon-and-attack-surface`, `recon-tooling`,
`resource-exhaustion`, `saml`, `scan-strategies`, `session-mfa-ato`,
`source-audit-playbook`, `sql-injection`, `ssti-and-deserialization`, `ssrf`,
`subdomain-takeover`, `supply-chain-and-ci`, `tooling-code-and-browser`,
`xss`, `xxe`.

## Maintenance

- Add a new pack only with frontmatter, `##` sections and no em dash; the test
  suite checks names and formatting.
- When a new external methodology review adds a topic, update this map and the
  pack count in README, AGENTS, CONTRIBUTING, PLAN, VISION, STAGES,
  ARCHITECTURE, CHANGELOG and the bundled skill.
