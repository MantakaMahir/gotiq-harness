---
name: counterevidence-and-severity
description: "Load when closing a lead, weighing evidence against a finding, or choosing a severity before the report."
---

# Counterevidence and severity

## When to use
- A lead looks real and you are about to mark it proven.
- A lead looks dead and you are about to drop it.
- You need to choose a severity, or defend one.
- Only run extra checks against targets listed in recorded scope.

## Understand the claim
- Write the claim in one sentence: who sends what, to where, and what they gain.
- Name the control that should stop it. If you cannot name one, find out whether any exists.
- List what must be true for the claim to hold: role, setting, network position, user action.
- Ask what result would prove you wrong. Run that check before you decide.

## Closure states
- Every lead ends in one of three states. Pick one and write the reason.
- `confirmed`: you saw the bad effect on the target and have evidence for it. Record it with `kaiken_prove`.
- `ruled_out`: you found a specific fact that breaks the claim. Record it with `kaiken_resolve` as `not_reproduced`, and put that fact in the note.
- `needs_follow_up`: the evidence does not settle it either way. Record it with `kaiken_resolve` as `inconclusive`, and name the missing piece and the next check.
- Use `dropped` for a lead you never ran, such as a duplicate or an out-of-scope target. Do not call it ruled out.
- When you are stuck between `ruled_out` and `needs_follow_up`, choose `needs_follow_up`.

## What counts as counterevidence
- A control that runs on this exact path, before the dangerous step, and rejects this exact input.
- A test with valid setup where the attack fails and the normal request still works.
- Proof that the attacker cannot reach or control the input.
- Proof that the exposed data is meant to be public, such as product documentation that says so.
- Record it with the same care as a finding: the request, the response, or the file and line.

## What does not rule out a lead
- Trust in a library. "The framework handles this" is a guess until you see it on, configured and used on this path.
- A control on another path. A check on the web route says nothing about the API route, the export job or the old version.
- A control in the wrong order. A check that runs after the write or the fetch does not prevent it.
- A control that fails open. If an error, timeout or missing value lets the request through, the control does not hold.
- A safe sibling. One handler that checks ownership does not show that the next handler does.
- Missing evidence. "I did not see it work" is not "it does not work". Check the setup, account and payload first.
- Difficulty. A hard attack may lower severity. It does not make the flaw go away.
- Operator settings. If an operator can turn the protection off, or must turn it on, record the default and the condition. Do not close the lead.

## How to close a lead
- Retry once with a clean session and known good input. Many failed proofs are broken tests.
- Trace the path from input to effect. Mark where each control sits and what it does on failure.
- Try one variation that skips the control: another method, version, content type or role. Stay within the approved risk level.
- If a control blocks it, quote that control in the note.
- If access or budget stops you, say so. That is `needs_follow_up`.

## Choose a severity
- Rate what you proved, not the worst thing you can imagine. Use the lowest level that fits the full evidence.
- `critical`: an outsider with little or no access takes over the system, or reads or changes sensitive data at large scale. No unusual conditions.
- `high`: serious harm with a modest requirement, such as a normal account. Examples: reading other users' private records, taking over an account, reaching admin functions.
- `medium`: real harm with a clear limit. It needs user action, a less common setting or a higher role, or it affects only a small amount of data.
- `low`: small effect or a hard set of conditions. Examples: internal paths in errors, or a weak check with another working control behind it.
- `info`: a useful fact or hardening note with no shown security effect.
- Leaked credentials rate as the access you proved with them. Seen but not used is `high`. `critical` needs proof that they give control, with approval to try them.
- A public list is not a finding by itself. If the proof says no private data was exposed, `high` is wrong: use `low` or `info`, or drop the lead.
- An internal note, version, path or fake key in debug output is `medium` at most until it gives access to something.
- Set `severity_reason` for `high` and `critical`: what was proven, and why it is not one level lower.
- Bug class does not set severity. SQL injection in a rarely used admin tool can rate below an IDOR on customer invoices.
- Lab or demo data limits real impact. Say so, and describe what the same flaw would mean with real data as a separate statement.

## Downgrade, do not delete
- If counterevidence shrinks the impact but the flaw is still real, lower the severity and keep the finding.
- Write what changed your mind: the control, the condition or the limited data.
- If only part of the claim is proven, file that part. Move the rest to a new lead.
- Raise severity only with new evidence, never to get attention.

## Check before filing high or critical
- The effect was observed on the target, not inferred from a version number or a code pattern.
- The proof works a second time from a clean session.
- The attacker's starting access is stated and realistic.
- A control request shows the difference between allowed and denied behavior.
- The affected data or function is named, and it is sensitive.
- You looked for a control on this path and recorded what you found.
- Every special condition is listed: settings, timing, roles, user action.
- The strongest argument against the finding is written down and answered.
- If any item fails, get the missing evidence or lower the severity.

## Retest property
- The control now runs on the affected path before the dangerous step, and denies when it errors. The old proof fails and the normal request still works.
- If a retest changes the conditions, rate the finding again from the new evidence.

## Reporting notes
- Include the counterevidence in the report. Readers trust a finding more when its limits are clear.
- State severity with one reason for it and one reason it is not higher.
- List `needs_follow_up` leads with the next check, so another person can continue.
- Avoid overclaiming with words like "could" and "might". Say what was shown and what was not.

## With Kaiken
- Tools: `kaiken_prove` (MCP: `kaiken_prove`), `kaiken_resolve` (MCP: `kaiken_resolve`), `kaiken_add_evidence` (MCP: `kaiken_add_evidence`), `kaiken_record_finding` (MCP: `kaiken_record_finding`), `http_request` (MCP: `kaiken_http_request`), `http_history` (MCP: `kaiken_http_history`), `load_skill`.
- Ready call: close a ruled-out lead with `kaiken_resolve(hypothesis_id="H-1", status="not_reproduced", note="control on /api/orders returns 403 for the test user")`; record a proven finding with `kaiken_prove(hypothesis_id="H-1", proof="...", evidence_ids=["E-1"], severity="high", severity_reason="...", steps=["..."], fix="...", verification="...")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
