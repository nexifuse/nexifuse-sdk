# NexiFuse SDK 1.0.3

Patch release of `@nexifuse/sdk`, `@nexifuse/cli` and `@nexifuse/mcp`.

## Fixed

- `attest()`, MCP `nexifuse.attest_action`, and `nxf attest action` now require the patient DID (`subject`). A missing subject no longer skips the consent check.
- `verify()` treats a receipt as self-access only when the actor is the patient. An agent receipt that names itself as subject no longer verifies as consented.
- `attest()` now requires an explicit `scope`. The previous default of `*` is gone; omitted scope fails closed.

## Impact on callers

- Calls to `attest()` without a `subject` fail at runtime with `ConsentError`. The TypeScript field stays optional to keep the 1.x API.
- Calls to `attest()` without a `scope` fail at runtime with `ScopeError`.
- `nxf attest action` requires `--subject`.
- Receipts issued on 1.0.2 by omitting `subject` name the agent as its own subject. After this release those receipts fail verification.

# NexiFuse SDK 1.0.2

Metadata-only patch release of `@nexifuse/sdk`, `@nexifuse/cli` and `@nexifuse/mcp`.

## Changed

- The packages now list npm keywords, so they are easier to find in npm search.

No code or API changes from 1.0.1.
