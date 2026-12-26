---
name: kubernetes-and-containers
description: "Load when a target exposes Kubernetes, kubelet, etcd, a dashboard, Docker API or runs containers, pods or serverless workloads."
---

# Kubernetes and containers

## When to use
- A URL, service, certificate or error page names Kubernetes, OpenShift, kubelet, etcd, a container registry or a Docker API.
- A workload runs in a cluster, exposes a pod, or mounts a service account token.
- SSRF, file read or a compromised workload may reach the API server, metadata or a mounted socket.
- Only test clusters and containers in recorded scope. Do not change workloads, delete pods or escalate beyond the boundary the engagement covers.
- Tool limits: the sandbox image has no Kubernetes client or cluster command-line tool, and its network is off until the operator records the `shell-network` approval. Test API server and kubelet endpoints that are in recorded `http(s)` scope with `http_request`; use `curl` through `terminal` after approval where a client certificate or raw TLS option is needed. Read manifests, compose files and config in the workspace with `read_file`, `search_files`, `rg` and `opengrep`. Full RBAC enumeration or exec sessions need operator-provided client output outside the sandbox unless an HTTP endpoint exposes them in scope.

## Map the cluster surface
- API server: ports 6443, 8443, 443, `/version`, `/api`, `/apis`, `/openapi/v2`, `/healthz`.
- Anonymous access: try unauthenticated API discovery and list calls. A 401 or 403 is normal; a 200 with objects is a finding.
- Kubelet: 10250 (authenticated/exec) and 10255 (read-only, if older), `/pods`, `/metrics`, `/run`, `/exec`, `/logs`.
- etcd: 2379 and 2380. Unauthenticated v2/v3 keys are critical. Do not write keys.
- Dashboards and admin tools: Kubernetes Dashboard with skip-login, Argo CD, Rancher, Lens, Headlamp, Kubeflow, Jenkins agents, Prometheus and Grafana.
- Container registries: anonymous pull, catalog listing, image layers with baked secrets or config, and mutable tags.
- Docker/containerd: Docker API on 2375 or a mounted `docker.sock`; containerd gRPC socket if mounted.

## Identity and access
- Map users, groups, roles and role bindings. Check cluster-admin bindings to default or anonymous groups, wildcard verbs and resources, and bindings to service accounts with token creation.
- A service account token is a bearer credential. Read `/var/run/secrets/kubernetes.io/serviceaccount/token`, namespace and CA only when the workload is in scope.
- Check token audience and expiry. A projected token for a specific audience may not work on the API server.
- Test `can-i` style questions from the low-privilege in-scope identity. Do not use a cluster-admin identity unless it is part of the engagement.
- Secrets: list and read access to `secrets` is a direct boundary crossing. Record key names and redact values. Check mounted secrets and environment values in the workload spec.

## Workload and container boundaries
- Check pod security: privileged containers, hostPID, hostNetwork, hostIPC, hostPath mounts, added capabilities (SYS_ADMIN, SYS_PTRACE, NET_ADMIN), and running as root.
- A privileged pod or hostPath mount can cross to the node. Prove only the safe identity or file read the engagement allows; do not modify node state.
- Mounted sockets (`docker.sock`, containerd, CRI-O) are host-level access from a pod.
- Check runC and container runtime CVEs by version, but validate exploitability only in a lab or with explicit approval.
- Network policies: check whether a pod can reach other namespaces, the API server, metadata or internal databases that should be isolated.
- Ingress and admission: ingress-nginx annotation or admission confusion, webhook failures that fail open, namespace labels that bypass policy.

## Serverless and container services
- Check public Cloud Run, Lambda function URLs, Azure Container Apps and app service endpoints for auth mode and exposed environment values.
- Check image build pipelines, Helm charts, Kustomize overlays, CI service accounts and artifact registries for writable paths or leaked tokens.
- Look for pod specs, compose files and Kubernetes manifests in the workspace. A manifest can reveal secrets, host mounts and permissive policies before probing.

## Prove it
- Show the exact endpoint or mounted credential, the API call or file read that crossed the boundary, and the returned object or identity.
- A successful version banner, open port or 403 with a hint is not a finding. Prove data, token use, execution or cluster-state visibility.
- Pair with a control showing the same request without the token or from an unprivileged identity fails.
- Redact tokens, secret values and customer data. Never print kubeconfigs or full service account JWTs.

## Retest property
- Anonymous API access is disabled, RBAC grants only required verbs, kubelet auth and authorization are enabled, etcd is not exposed, privilege and host mounts are blocked, and network policy limits lateral reach. The old request or pod capability fails while normal workloads run.

## Reporting notes
- Name the cluster or workload, endpoint, identity, permission evaluated and exact data or action reached.
- Separate a misconfiguration that is only reachable from a compromised pod from one reachable from the internet; the severity and fix differ.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for in-scope API server, kubelet and dashboard endpoints, `http_diff` (MCP: `kaiken_http_diff`), `read_file` and `search_files`, `terminal` (MCP: `kaiken_sandbox`) for `opengrep`, `rg` and `curl`, `python_exec` (MCP: `kaiken_sandbox`), `oob_start` (MCP: `kaiken_oob`) for SSRF callbacks, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/version")`; then `http_request(method="GET", url="{target_url}/api/v1/pods")` for anonymous API discovery in scope; for a manifest search `search_files(query="hostPath", glob="*.yaml")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
