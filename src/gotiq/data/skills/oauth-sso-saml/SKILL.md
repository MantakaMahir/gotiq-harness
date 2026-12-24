---
name: oauth-sso-saml
description: "Load when a target uses OAuth, OIDC, SAML, social login, SSO callbacks or account linking."
---

# OAuth, OIDC, SAML and SSO

## When to use
- Login or signup with Google, GitHub, Microsoft, Okta, Auth0 or a custom IdP.
- SAML assertion consumer endpoints, metadata files, ADFS or Shibboleth.
- Account linking, invite acceptance, email verification and SSO domain rules.
- Only test targets in recorded scope and accounts you control. Never attack a real identity provider.

## OAuth and OIDC: map the flow
- Record `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge` and callback behavior.
- Note whether the client is public or confidential and whether PKCE is required.
- Note how the app links an IdP identity to a local account: email match, verified email, subject id or user-supplied field.

## OAuth and OIDC: high-value probes
- `redirect_uri`: exact match, path traversal, extra path segments, suffix tricks, encoded characters, localhost or open redirects on the client. Confirm the authorization server actually redirects with the code or token.
- `state` and `nonce`: missing, static, weak, not bound to the session, replayable.
- PKCE downgrade or missing verification on public clients. Authorization code replay and code injection.
- Token validation: wrong audience, wrong issuer, unsigned or `alg` confusion, expired token accepted, token from one client used at another.
- Account linking takeover: pre-register a victim's email when unverified, link an IdP account by email, or change the linking target through a user-controlled field.
- Login CSRF and consent CSRF: force a victim's browser to finish a flow into an attacker-controlled test account.
- Scope escalation and scope reuse across tenants. Check logout and token revocation.

## SAML: map and probe
- Fetch SP metadata and note ACS URL, entity id, NameID format and signing requirements.
- In a lab or test tenant you own, check XML signature wrapping, signature stripping, unsigned assertion acceptance, comment injection in NameID or attributes, and replay within the validity window.
- Check audience, destination, recipient, issuer and time-window validation, not only the signature.
- Check IdP-initiated versus SP-initiated flows and whether the ACS trusts assertions from another IdP or tenant.
- Never send modified assertions to a production IdP or another customer's tenant.

## SSO and domain rules
- Check whether a local password login can bypass SSO, or whether an unverified email can enter an SSO domain.
- Check invite flows and email change flows for domain enforcement bypasses.
- Check whether admin role or group claims from the IdP are trusted without allowlists.

## Prove it
- Show a login or token exchange that reaches the victim test account or an account you do not control, using your own second test account as the target.
- Pair the exploit request with a normal login that still works.
- For SAML, capture the assertion structure (tokens and personal data redacted) and the resulting session identity.
- A permissive redirect_uri without a delivered code or token is only a lead, not proof.

## Retest property
- Redirect URIs match exactly, state and nonce are verified and single-use, tokens are validated for issuer, audience and algorithm, assertion signatures cover the whole assertion, and account linking requires verified ownership. The old exploit fails while normal SSO works.

## Reporting notes
- Include the full flow with requests in order, the trust boundary that broke and the affected identity.
- Redact codes, tokens, assertions and personal data. Never include a reusable token in the report.
