---
name: saml
description: "Load when a target uses SAML SSO: assertion consumer endpoints, XML signature wrapping, signature stripping, comment injection, audience and destination checks, replay and IdP trust."
---

# SAML SSO

## When to use
- A SAML assertion consumer service (ACS), SP metadata, `SAMLResponse` parameter or `RelayState` flow.
- IdP-initiated or SP-initiated SSO through Okta, Entra ID, ADFS, Shibboleth or another SAML provider.
- Account linking, NameID attributes, role or group claims delivered in assertions.
- Only test a tenant or IdP you own or an isolated lab. Never send modified assertions to a production IdP or another customer's tenant.

## Map the SAML flow
1. Fetch SP metadata from the documented metadata URL if in scope, for example `/saml/metadata`, `/metadata.xml` or `/.well-known/saml-metadata`. Record entity ID, ACS URL, NameID format, signing certificate and requested attributes.
2. Open the login flow with `browser` or `http_request` and record the redirect chain to the IdP, `SAMLRequest`, `RelayState`, the callback `SAMLResponse` and the resulting session. Redact the assertion and codes.
3. Record how the SP validates: signature on Assertion or Response, trusted IdP certificate, XML canonicalization, audience, destination, recipient, issuer, `NotBefore` and `NotOnOrAfter`, `InResponseTo`, `AuthnInstant`, NameID and attribute mapping.
4. Note whether IdP-initiated assertions are accepted without a matching `AuthnRequest`, and whether an assertion from one IdP or tenant is accepted by another SP or tenant.

## Test steps and payload shapes
### XSW, signature stripping and comment injection
- **Signature stripping.** Take a valid assertion issued to your test account by a test IdP or lab fixture, remove the `<ds:Signature>` element or move it outside the signed Assertion, and submit the modified response to the ACS. Expected safe result: the SP rejects an unsigned or stripped assertion with a generic error and no session. Vulnerable result: the SP accepts it and issues a session for the assertion subject.
- **XML signature wrapping (XSW).** Use an assertion legitimately signed by the test IdP. Keep that signed Assertion element intact inside a wrapper such as `<Extensions>`, `<Object>`, `<Advice>` or a cloned `<Response>`, and put a different Assertion with a test subject and attributes where the SP reads the identity. Submit it to the ACS. Expected safe result: the SP validates the signature over the exact Assertion that supplies the identity and rejects or ignores the wrapped element. Vulnerable result: the SP accepts the modified identity because it validates one signed node and reads another. You need a real signed assertion from your test IdP; do not attempt to forge a signature by hand.
```xml
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <saml:Assertion ID="unsigned-identity">
    <saml:Issuer>https://idp.example.test</saml:Issuer>
    <saml:Subject><saml:NameID>test-user@example.test</saml:NameID></saml:Subject>
    <saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
  </saml:Assertion>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo>...</ds:SignedInfo>
  </ds:Signature>
</samlp:Response>
```
- **Comment injection in NameID or attributes.** Split a test identity with an XML comment, for example `test-user@example.test<!--kaiken-->@attacker.example.test`, or insert a comment before the domain. Submit it from your test IdP or directly to the ACS. Expected safe result: the SP parses the exact text value and does not treat the comment as a separator that changes the identity. Vulnerable result: one parser sees the identity before the comment while the SP or directory binds the identity after the comment, for example a test account takeover between two test users.
- **Signature algorithm and trust.** Check whether the SP accepts a weak or missing signature algorithm, a signature from an embedded or untrusted certificate, or a certificate from another test tenant. Expected safe result: only pinned trusted IdP certificates and strong algorithms are accepted. Provide a test certificate you control only in an isolated lab, never a real IdP.

### Audience, destination, issuer and time checks
- Send a valid test assertion whose `Audience` names another SP or test tenant to the target ACS. Expected safe result: rejection because audience does not match the target entity ID. Vulnerable result: the target accepts a token meant for a different recipient.
- Send an assertion with `Destination` pointing at another ACS URL or with a mismatched `Recipient` in `SubjectConfirmationData`. Expected safe result: rejection. Vulnerable result: the ACS accepts an assertion intended for another endpoint or host.
- Send a valid assertion issued by one test IdP to an SP configured for another issuer. Expected safe result: rejection of the untrusted issuer. Vulnerable result: the SP trusts any issuer or a second tenant certificate.
- Change `InResponseTo` or submit an unsolicited IdP-initiated assertion when the SP requires a matching `AuthnRequest`. Expected safe result: the SP rejects unsolicited or mismatched responses when it requires SP-initiated flow.

### Replay and time window
- Replay the same valid assertion twice within its `NotOnOrAfter` window, and once after expiry. Expected safe result: the second submission is rejected because the assertion id or `InResponseTo` is single-use, and expired assertions are rejected. Vulnerable result: a replay creates a second session or logs into the test account again.
- Test a small clock skew window with an assertion near expiry. Record the skew the SP allows; a configured skew is not a bug by itself.

### SSO domain and attribute trust
- Check whether local password login bypasses SSO for the same domain, whether an unverified email enters an SSO domain, and whether admin role or group attributes from the assertion are trusted without allowlist or mapping checks.
- Check whether a user can change the NameID or attribute mapping through an account field or linking flow. Use your two test accounts.

## Encoding and decoding helper
- SAMLResponse is base64 XML, sometimes deflated for redirect binding. Decode and re-encode locally with Python standard library only; redact real assertions:
```python
import base64, zlib

raw = base64.b64decode("...")  # your test SAMLResponse only
try:
    xml = zlib.decompress(raw, -15)
except zlib.error:
    xml = raw
print(xml[:2000].decode("utf-8", "replace"))
```
- Expected result: readable XML or a clear decoding error. Do not paste full live assertions into notes or chat.

## Proof rule
- Show a recorded ACS request with a modified or replayed assertion that the SP accepted, the resulting session or account identity, and the test account the session belongs to. Pair it with a control: the genuine test assertion succeeds, and the same modification on a patched or rejecting path fails.
- For XSW or comment injection, capture the signed element structure, the identity read by the SP, the response status or session cookie evidence (masked), and the exact difference from the control. A signature error page is not proof of acceptance.
- For audience, destination, issuer or replay findings, show the mismatch and that the SP still issued a session; a rejected assertion is a lead, not proof.

## False positive check
- The SP rejected the modified assertion; error wording that looks detailed is not acceptance.
- The role or attribute in the assertion already belongs to your own test account or group.
- The SP requires a fresh `InResponseTo` and rejected your replay even though a new login page appeared.
- The signed node and the identity node are the same element; your wrapper did not change the parsed identity.
- The test tenant explicitly trusts the issuer or certificate you used.
- The browser or test IdP reused a cached session from an earlier flow.

## Limitations
- The sandbox has no XML signature verification or signing library. Python standard library can base64-decode, inflate and parse XML, but it cannot validate or create XMLDSig signatures.
- You cannot forge cryptographic signatures or produce a valid XSW payload without a genuine signed assertion from your own test IdP or lab fixture. Focus on logic flaws, stripping, replay and mismatched checks where a real test assertion is available, and have the operator provide signed test fixtures.
- Browser SAML flows may redirect through a real IdP; the scope-checked browser blocks out-of-scope origins. Use an in-scope test IdP or operator-provided responses where the real IdP is out of scope.

## Retest property
- The SP verifies the signature over the exact assertion that supplies identity, rejects unsigned, wrapped, stripped and comment-modified values, validates audience, destination, recipient, issuer and time window, rejects replayed assertions and binds NameID and attributes only from trusted mappings. The old modified assertion fails while normal test SSO works.

## Reporting notes
- Include the ACS URL, IdP and SP entity IDs, assertion structure with values redacted, modification performed, resulting identity and session evidence, and control results. State what the test IdP provided versus what you constructed.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for metadata GETs and approved ACS POSTs, `http_history` (MCP: `kaiken_http_history`), `http_diff` (MCP: `kaiken_http_diff`) for identity differences, `browser` (MCP: `kaiken_browser`) for the SSO redirect flow, `python_exec` (MCP: `kaiken_sandbox`) for base64 and XML decoding, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/saml/metadata")`; the ACS POST needs approval: `http_request(method="POST", url="{target_url}/saml/acs", headers={"Content-Type": "application/x-www-form-urlencoded"}, body="SAMLResponse=...&RelayState=...", hypothesis_id="H-1")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including every SAMLResponse POST) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OASIS SAML 2.0 Core: https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
- OASIS SAML 2.0 Bindings: https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
- OWASP SAML Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html
