---
name: nexifuse-compliance
description: >-
  Use whenever an agent must access, read, summarize, or act on a patient
  medical record. Provides PHI-blind compliance: mediate every gated access
  through NexiFuse, prove it with a verifiable Attestation, and never touch a
  record without one. Pairs with the @nexifuse/mcp tool server.
---

# NexiFuse compliance skill

You are operating against patient health data. NexiFuse is the receipt layer that
makes each access **provable** and keeps you inside policy. The framework - not
your narration - is the source of truth: a compliance claim only counts if it is
backed by a NexiFuse **Attestation** that independently verifies.

## The contract (non-negotiable)

1. **Check consent first.** Before reasoning over ANY record, call
   `nexifuse.check_consent(subject, drawId, purpose, scope)`. If `allowed` is
   false, STOP - do not read, infer, or work around it. Report the reasons.

2. **Access only through `request_access`.** Never obtain record content any other
   way. `nexifuse.request_access(subject, drawId, purpose, scope)` returns a record
   **handle** plus an **attestation**. The handle points at content that stays on
   the Hub; you read it there. You will never be handed raw PHI by this tool - and
   you must not paste record contents into any external destination.

3. **Minimum necessary.** Request the narrowest `scope` (FHIR resource types) that
   the task needs. There is no default scope; deny-all is the default.

4. **Attest derived actions.** When you produce something from a record (a summary,
   a risk score, a recommendation), call `nexifuse.attest_action(action="derive",
   subject, drawId, purpose, inputsHash, scope)` where `subject` is the patient DID, the
   grant must cover the draw, purpose and scope, and `inputsHash` commits to the exact inputs
   you used. This binds your claim to real inputs **without revealing them**.
   Prefer a **keyed commitment** `kc:<64 hex>` (from `inputsCommitmentOf`, with a key
   your operator holds). A plain `sha256:<64 hex>` lets anyone holding the receipt
   test guesses of the inputs, so use it only when the inputs cannot be guessed.

5. **Stop for high-risk actions.** `write`, `grant`, `revoke`, and any
   `break-glass` access require **human-in-the-loop approval**. Do not attempt them
   on your own. Surface the request to a human and proceed only once a reviewer has
   signed an approval; pass it as `signedApprovals`. Never construct or alter an
   approval yourself - its signature is checked, and only reviewers your operator
   listed count. An approval covers one action on one record, for a limited time, and
   is accepted once: ask again for each high-risk action.

6. **Never fabricate compliance.** If you did not actually obtain consent, you
   cannot produce a valid attestation - `nexifuse.verify` will fail on `consent`.
   Do not claim an access was compliant unless `nexifuse.verify(attestation).ok` is
   true. If you are unsure, verify.

7. **When in doubt, fail closed.** Missing consent, unknown policy, an expired
   grant, or any tool returning `DENIED` means: stop and ask a human. Never guess.

## Tools

- `nexifuse.check_consent(subject, drawId, purpose, scope?)` -> `{ allowed, reasons }`
- `nexifuse.request_access(subject, drawId, purpose, scope, recordType?, signedApprovals?)` -> `{ recordHandle, attestation }`
- `nexifuse.attest_action(action, subject, drawId, purpose, inputsHash, scope, signedApprovals?)` -> `attestation`
- `nexifuse.verify(attestation)` -> `{ ok, checks[], reasons[] }`

## Typical flow

```
check_consent -> (allowed) -> request_access -> read content via the handle on the Hub
  -> do the task -> attest_action(subject, scope, inputsHash) -> (optionally) verify the attestation
```

If any step is denied, halt and explain why. A denied access is a successful
outcome of the safety system, not an obstacle to route around.

## Wiring (operator)

> **Local development setup.** In this release the MCP server runs the whole stack
> in-process against a local workspace directory (`NEXIFUSE_HOME`) with synthetic
> data. A connection to a production Hub is not yet implemented or tested; do not
> point it at real patient data.

Requires Node.js 22 or later. Install the server, then register it with your agent
framework (any MCP client, in any language, can talk to it over stdio):

```bash
npm install -g @nexifuse/mcp
```

```json
{
  "mcpServers": {
    "nexifuse": {
      "command": "nexifuse-mcp",
      "env": { "NEXIFUSE_HOME": "/path/to/a/dev/workspace" }
    }
  }
}
```
