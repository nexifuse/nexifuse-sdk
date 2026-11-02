# Evidence bundles

Machine-readable artifacts so a **third party** can verify a demo receipt with zero
trust in NexiFuse. Everything here is synthetic.

| File | Role |
|------|------|
| `demo-bundle.json` | Offline signed-notary evidence (CI regenerates and verifies it) |
| `demo-context.json` | DID docs, grants and log segment for the offline verify |

## Reproduce

```bash
npm ci
npm run verify:evidence               # receipt -> Merkle root -> notary anchor -> receipt verdict
npm run verify:evidence:reproducible  # regenerating from source gives the same bytes
```

## What this proves, and what it does not

It proves that the receipt verifies (signature, log chain, consent, scope, freshness,
policy), that it is a leaf of the Merkle root, and that the root carries a valid
signature from the notary key in `demo-context.json`.

It does **not** prove that any real organization issued or witnessed it. The patient,
agent and notary keys are fixed **demo keys** derived from published seeds, so anyone
can produce a bundle that passes this check. To verify a real bundle, build the DID
resolver from keys you obtained independently.

This release ships no on-chain (Midnight) evidence. `verifyEvidenceBundle()` accepts a
`confirmOnChain` callback for your own witness read-back, and a bundle may name its
anchoring contract's source in `contract.compactSource` for a checksum check.
