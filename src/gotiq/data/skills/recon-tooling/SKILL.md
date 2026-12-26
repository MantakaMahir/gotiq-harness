---
name: recon-tooling
description: "Load for asset discovery, subdomain and DNS mapping, staged port scans, internal network reach, and the CLI recon tools in the sandbox."
---

# Recon and tooling

## When to use
- A new domain or IP range is in scope and you need a live host, port and URL inventory.
- The target may have forgotten subdomains, internal services, old infrastructure or dangling DNS.
- You need focused commands for subfinder, httpx, naabu, nmap, katana, ffuf, nuclei or curl.
- Stay inside the recorded scope. Subdomain tools can discover hosts outside scope; filter before touching them. Respect request budget and pacing.

## Asset discovery
- Use `subfinder`, certificate transparency, DNS records and links from the target to list candidate hostnames, then resolve them.
- Check apex and common service prefixes only when they are in scope. Do not run broad brute-force wordlists against production without approval.
- `httpx` is the first live check: status, title, TLS certificate, tech, redirect location and response length.
- Check DNS hygiene: dangling CNAME or A records, unclaimed cloud buckets, expired services, wildcard DNS, zone transfer (AXFR) only if authorized.
- Check infrastructure lifecycle: who owns the domain, old staging and dev hosts, static hosting, package registries and abandoned third-party integrations.
- For web apps, fetch `/robots.txt`, `/sitemap.xml`, `/openapi.json`, `/swagger.json`, `/.well-known/security.txt` and linked scripts before guessing routes. Gotiq tracks read-only discovered endpoints in its surface ledger.

## Port and service mapping
- Start from the network path: which CIDR or host is reachable from the test location.
- Host discovery without ping: ARP on local Ethernet, TCP SYN or connect to common ports, and protocol-specific probes.
- Stage ports: top common ports first, then a targeted list for the host role. Add UDP and IPv6 passes only when relevant and in scope.
- `nmap -sV` or banner grabs identify service versions. `naabu` is useful for fast port discovery, then verify exposed ports with a second tool.
- Service identification: SMB signing and shares, LDAP rootDSE, WinRM, RDP, SSH banner, databases, Kubernetes, Docker API, web admin panels.
- Check management interfaces: Jenkins, Grafana, Prometheus, Kibana, Spring Actuator, phpMyAdmin, adminer, portainer and cloud consoles.
- Internal network checks: SMB shares, AD identity services, MSSQL/PostgreSQL service discovery, deployment and configuration managers. Use supplied credentials and pinned destinations only.

## Web crawling and fuzzing
- `katana` or the Gotiq browser maps same-origin routes, scripts and forms. Keep depth and scope tight.
- `ffuf` for content, parameter or vhost discovery only with a small curated wordlist and rate limits. A 200 with the same soft-404 size is not a hit; baseline and filter.
- `nuclei` for known CVE and misconfiguration templates. A template match is a lead; validate the finding with a manual request and proof.
- `curl` or Gotiq `http_request` for minimal manual probes. `hurl` for repeatable regression chains.
- Save raw findings under the run workspace and redact secrets before evidence.

## Typical command patterns
- Resolve and probe: `subfinder -d example.com -silent` then `httpx -l hosts.txt -sc -title -tech-detect -follow-redirects`.
- Ports: `naabu -list hosts.txt -top-ports 1000 -rate 100` then targeted `nmap -sV -Pn -p <ports> <host>`.
- Crawl: `katana -u https://app.example -d 2 -jc -silent -rl 20`.
- Content: `ffuf -u https://app.example/FUZZ -w /opt/gotiq/wordlists/common.txt -mc 200,204,301,302,401,403 -rate 20`.
- Templates: `nuclei -l urls.txt -severity medium,high,critical -rl 20 -stats`.
- Always check each tool's scope flags and prefer the built-in Gotiq HTTP, browser and surface tools when they cover the job, because they enforce scope, budget and logging.

## Prioritize and prove
- Rank leads by data value and reach: admin and debug routes, API docs, auth flows, user data, uploads, old versions, exposed management services.
- A discovered host, open port, version banner or template hit is a lead. Prove data, access or execution with a request or controlled interaction.
- Record what you did not scan and why: excluded hosts, filtered ranges, rate limits and time budget.

## Retest property
- The old path is closed, the exposed service requires auth or is removed, the dangling DNS record is cleaned and the discovery finding no longer reproduces. Legitimate traffic and hostnames still work.

## Reporting notes
- Include the discovery path, exact host or endpoint, service version, proof request and scope check.
- Do not dump raw scan output as a report. Keep only the lines that support the finding.
