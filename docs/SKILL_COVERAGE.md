# Skill coverage map

Last updated: 2026-12-25.

Gotiq has 46 built-in skill packs. During the methodology review we read the public Strix skills, the Shannon prompt set and the
PentestGPT Supervisor/Executor design in the local evaluation checkouts. This
file maps those source topics to the Gotiq pack that carries the method. The
`fix-verification` pack is adapted from Strix. See
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Strix skill topics

| Strix source | Gotiq pack(s) |
|---|---|
| `analysis/counterevidence.md` | `counterevidence-and-severity` |
| `analysis/fix_verification.md` | `fix-verification` |
| `analysis/severity_calibration.md` | `counterevidence-and-severity` |
| `analysis/source_aware_discovery.md` | `source-audit-playbook`, `frameworks-and-source-review` |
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
| `frameworks/django.md` | `framework-deep-dives`, `frameworks-and-source-review` |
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
| `technologies/electron_desktop_apps.md` | `observability-and-desktop` |
| `technologies/firebase.md` | `identity-platforms` |
| `technologies/grafana_prometheus.md` | `observability-and-desktop` |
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
| `vulnerabilities/argument_injection.md` | `web-edge-cases`, `command-injection-rce` |
| `vulnerabilities/authentication_jwt.md` | `authentication-jwt` |
| `vulnerabilities/broken_function_level_authorization.md` | `access-control-idor` |
| `vulnerabilities/browser_security.md` | `browser-security` |
| `vulnerabilities/business_logic.md` | `business-logic-race` |
| `vulnerabilities/csrf.md` | `csrf` |
| `vulnerabilities/header_injection.md` | `cache-host-header-redirect` |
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
| `vulnerabilities/query_language_injection.md` | `web-edge-cases` |
| `vulnerabilities/race_conditions.md` | `business-logic-race` |
| `vulnerabilities/rce.md` | `command-injection-rce` |
| `vulnerabilities/semantic_confusion.md` | `web-edge-cases` |
| `vulnerabilities/sql_injection.md` | `sql-injection` |
| `vulnerabilities/ssrf.md` | `ssrf` |
| `vulnerabilities/ssti.md` | `ssti-and-deserialization` |
| `vulnerabilities/subdomain_takeover.md` | `subdomain-takeover` |
| `vulnerabilities/weak_password_detection.md` | `web-edge-cases`, `authentication-jwt` |
| `vulnerabilities/xss.md` | `xss` |
| `vulnerabilities/xxe.md` | `xxe` |

The Strix `README.md` is an index and maps to no single pack.

## Shannon prompt topics

| Shannon prompt area | Gotiq pack(s) |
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
| `exploit-miscellaneous.txt` | `exploit-chaining`, `web-edge-cases` |
| `validate-authentication.txt` | `exploit-chaining`, `authentication-jwt` |
| `report-executive.txt` | `counterevidence-and-severity`, `exploit-chaining`, `fix-verification` |

## PentestGPT design topics

| PentestGPT module or prompt contract | Gotiq pack(s) |
|---|---|
| Supervisor / Executor split, one evidence-backed task at a time | `planner-executor-discipline` |
| Plan validation, leases, retries, completion evidence | `planner-executor-discipline`, `source-audit-playbook` |
| Memory and trace receipts, no reliance on chat memory | `planner-executor-discipline`, `exploit-chaining` |
| Task formation and class boundaries | `source-audit-playbook`, `planner-executor-discipline` |

## Agent and MCP security packs

| Gotiq pack | Focus | Primary sources |
|---|---|---|
| `ai-agent-security` | Prompt injection, indirect injection through untrusted content, tool misuse and exfiltration, over-permissioned tools, approval and sandbox bypass | OWASP Top 10 for LLM Applications; OWASP Agentic AI Threats and Mitigations; OWASP Top 10 for Agentic Applications 2026 |
| `mcp-servers` | Tool poisoning, token passthrough, tools changing after approval, config swaps, tool name clashes, MCP supply chain | MCP Security Best Practices; MCP Authorization and Tools specifications; OWASP MCP Top 10 |

## Complete pack index

`access-control-idor`, `ai-agent-security`, `api-security`,
`api-surface-testing`, `authentication-jwt`, `browser-security`,
`business-logic-race`, `cache-host-header-redirect`, `cloud-and-secrets`,
`cloud-providers`, `command-injection-rce`, `counterevidence-and-severity`,
`csrf`, `expert-methodology`, `exploit-chaining`, `file-upload-path-traversal`,
`fix-verification`, `framework-deep-dives`, `frameworks-and-source-review`,
`graphql-and-websockets`, `http-request-smuggling`, `identity-platforms`,
`information-disclosure`, `kubernetes-and-containers`, `llm-and-ai-apps`,
`mass-assignment`, `mcp-servers`, `nosql-injection`, `oauth-sso-saml`,
`observability-and-desktop`, `planner-executor-discipline`,
`prototype-pollution`, `recon-and-attack-surface`, `recon-tooling`,
`scan-strategies`, `session-mfa-ato`, `source-audit-playbook`,
`sql-injection`, `ssti-and-deserialization`, `ssrf`, `subdomain-takeover`,
`supply-chain-and-ci`, `tooling-code-and-browser`, `web-edge-cases`, `xss`,
`xxe`.

## Maintenance

- Add a new pack only with frontmatter, `##` sections and no em dash; the test
  suite checks names and formatting.
- When a new external methodology review adds a topic, update this map and the
  pack count in README, AGENTS, CONTRIBUTING, PLAN, VISION, STAGES,
  ARCHITECTURE, CHANGELOG and the bundled skill.
