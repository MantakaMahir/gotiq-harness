---
name: cloud-providers
description: "Load when testing AWS, Azure or GCP: keys, IAM, storage, metadata, serverless and cross-account trust."
---

# Cloud providers: AWS, Azure and GCP

## When to use
- The target runs on or integrates with AWS, Azure or GCP.
- Leaked keys, environment values, mobile config, JS bundles or CI files name a cloud account or identity.
- SSRF, file read or exposed dashboards may reach metadata or cloud APIs.
- Only touch assets in recorded scope. Use a found key only for the minimum read needed to classify its access. Never delete, write or bulk-export customer data.
- The sandbox has no cloud CLI, and Kaiken scope accepts `http(s)` URLs only. Most cloud API checks need the operator to run read-only commands outside the sandbox and provide the output. Inside scope, use `http_request` for cloud-hosted HTTP endpoints or `curl` through `terminal` after the `shell-network` approval.

## AWS

### Identity and access
- Classify a key with STS `get-caller-identity`, then read only the IAM, S3 or service policy calls needed to prove reach.
- Map users, roles, trust policies, inline and attached policies, permission boundaries, SCPs and resource control policies. An identity allow is not effective permission when a boundary or resource policy denies.
- High-value escalation shapes: policy version rollback, attaching a policy to a role or user, creating a role with a trusted principal, updating a function or container config, passing a role, and account trust with a weak `Principal` or `ExternalId` condition.
- Check Cognito user pools and identity pools. An unauthenticated identity pool role with data or function access is a real boundary crossing.
- Redact access key IDs, secret keys and session tokens everywhere.

### Storage, data and compute
- Separate three S3 questions: does the bucket name exist (HEAD can return 403), is anonymous listing allowed, and can an anonymous or low-privilege caller read a specific object.
- Check bucket policies, ACLs, Block Public Access, CORS, object ownership and presigned URL scope. Do not enumerate unrelated bucket names or other tenants.
- Check public EBS, RDS and AMI snapshots, open search domains, public Lambda function URLs, API Gateway keys and AppSync auth modes.
- Metadata service: IMDSv1 answers with no special header and no token; IMDSv2 needs a PUT token first. Treat a returned credential as sensitive and prove only identity or a single safe read.
- Check Secrets Manager, SSM Parameter Store and KMS policies for a read path from the identity in scope.
- Note CloudTrail, Config and GuardDuty gaps only when they change detection or evidence, not as generic advice.

## Azure and Microsoft Entra

### Identity and access
- Separate Entra directory roles from Azure RBAC roles on subscriptions, resource groups and resources.
- Map app registrations, enterprise applications, service principals, managed identities, federated credentials and owners.
- Check PIM eligibility versus activation, Conditional Access coverage and exclusions, MFA enforcement and legacy auth.
- High-value paths: an app secret or certificate on a privileged service principal, an owner or role-assignment permission on a subscription, a managed identity that can read a vault or storage account, and a federation or redirect URI that can issue a token for another principal.
- Managed identity token endpoint is reachable from the workload. Prove only the token audience and one read that the identity should not have.
- Azure IMDS requires the `Metadata: true` request header; requests without it are rejected. Check for that header and never assume Azure metadata answers like AWS IMDSv1.

### Storage and services
- Blob and File storage: anonymous container access, stored access policies, SAS expiry, permissions, IP binding and signed identifier scope.
- Key Vault: access policy versus RBAC mode, secret and key permissions, network rules and managed identity access.
- Check public Function Apps, Logic Apps, App Service SCM endpoints, Azure DevOps feeds, container registries and VMs with public management ports.
- ARM templates, deployment history and runbooks can hold secrets or execution paths. Read only what scope allows.

## Google Cloud

### Identity and access
- Map primitive, predefined and custom roles, IAM conditions, service accounts, keys, impersonation roles and workload identity bindings.
- High-value paths: `iam.serviceAccounts.actAs` plus a privileged service account, project or folder owner, service account key creation, and Cloud Run or function deploy permissions.
- Check whether a service account key is user-managed, old or unused. Classify with token info or a single safe read, then redact.
- Organization policies and VPC service controls may block a path even when IAM allows it.

### Storage and services
- GCS: bucket names are globally unique across all projects, so a bucket name cannot exist in another region under another project. 403 means the bucket exists but access is denied; 404 means the bucket name does not exist or is not visible through this endpoint. A 404 is not a wrong region signal. Check anonymous listing, object read, uniform access, public access prevention and signed URLs.
- Metadata server: requests need `Metadata-Flavor: Google`. Check service account token and project metadata only when in scope.
- Check public Cloud Run, Cloud Functions, App Engine handlers, Firebase projects, GKE workload identity and Artifact Registry access.
- GKE: map Kubernetes RBAC separately from GCP IAM. A GKE service account and a Kubernetes service account token are different credentials.

## Prove it
- Show the exact identity or anonymous path, the cloud action allowed, and a single read or action that crosses the intended boundary.
- Pair with a control: same request as anonymous or a lower-privileged test identity fails.
- State which account, subscription, project, bucket or resource was accessed, and what you deliberately did not touch.
- Never paste live keys, tokens, full metadata documents or customer records into evidence.

## Retest property
- Public access is blocked, the key or secret is revoked or rotated, the role or policy grants only the required action, trust conditions are tightened, and metadata access is restricted. The old request or identity fails while the legitimate workload still works.

## Reporting notes
- Include the cloud, resource type, principal, permission path, request IDs or command evidence, and the smallest fix.
- Separate a leaked credential from the privilege it grants: a key with no useful permission is still a secret exposure, but its severity is different.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for exposed cloud-hosted HTTP endpoints, `http_diff` (MCP: `kaiken_http_diff`) for two-identity reads, `oob_start` and `oob_poll` (MCP: `kaiken_oob`) for SSRF callbacks, `terminal` and `python_exec` (MCP: `kaiken_sandbox`) for `curl` and small scripts after `shell-network` approval, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/storage/list")` for an in-scope app proxy; `terminal("curl -sS -m 5 -H 'Metadata: true' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'")` only when the metadata host is explicitly in scope, `shell-network` is approved and the probe is an approved SSRF test.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
