# NexiFuse SDK - Architecture

Technical overview of how the SDK works.

## What it is

NexiFuse is a **receipt layer** for healthcare data access, plus **DID-keyed encryption
middleware**. Every access or action (read, grant, revoke) produces a small, signed,
tamper-evident receipt that proves the action was compliant, and that receipt contains
none of the patient's data. Anyone can verify a receipt later, offline, without trusting
the issuer.

There is one primitive, the **Attestation**, and one engine (the SDK). The CLI, the MCP
server, and the Skill are thin adapters over it, so the logic is never forked.

## Tech stack

### Language and runtime

| | |
|---|---|
| Language | TypeScript (ESM, `"type": "module"`) |
| Runtime | Node.js `>= 22` |
| SDK runtime dependencies | **zero** - `@nexifuse/sdk` uses only the Node standard library |
| Distribution | compiled JS (`dist/`) with `.d.ts` types; the CLI and MCP server are each one bundled file |

The zero-dependency core is deliberate. All cryptography uses the built-in `node:crypto`.
Nothing third-party runs at
runtime, so the supply-chain surface is Node itself.

### Cryptography (all via `node:crypto`)

| Purpose | Primitive |
|---|---|
| Actor signatures | Ed25519 (EdDSA), or RSA (RS256) |
| Record encryption | AES-256-GCM (one-time content key) |
| Key wrapping, per DID | RSA-OAEP-256, or X25519 + HKDF (A256GCM) |
| Hashing, log chain, Merkle | SHA-256 |

### Standards

| Standard | Used for |
|---|---|
| RFC 7515 (JWS) | compact-JWS signatures over the canonical core |
| RFC 8785 (JCS) | canonicalization, byte-identical across TypeScript and Python |
| RFC 8410 | Ed25519 key encoding |
| RFC 6962 | Merkle tree batching (Certificate Transparency) |
| RFC 3339 | timestamps |
| RFC 3161 | optional TSA timestamping (alternative to the on-chain anchor) |
| W3C DID / VC | identifier and attestation shape |

### Storage and infrastructure

| Concern | Technology |
|---|---|
| Consent / log / sealed records | in-memory stores in the SDK; implement the store interfaces for a database (adapters planned) |
| Key custody | HashiCorp Vault (transit engine) via `@nexifuse/sdk` (`VaultTransitClient`, `VaultRsaSigner` / `VaultRsaDecryptor`); host sets `VAULT_*` env |
| HTTP layer | Express 5, web verifier only (`apps/verify-web`) |

### Blockchain

| | |
|---|---|
| Network | Midnight (per-project: mainnet or preprod) |
| On-chain data | batched Merkle roots + consent commitments only (no PHI) |
| Proof server | **project config** — `MIDNIGHT_PROOF_SERVER`, or a hosted prover such as Arkhia ZkPaaS (`ARKHIA_API_KEY`); never hard-coded in the SDK. Local `127.0.0.1:6300` only when a project sets `proofServer: "local"`. A proof server sees private proof inputs: use one you control or explicitly trust. |
| Runtime | `@midnight-ntwrk/*` wallet and submission code are supplied by the application (not in this release), so the SDK stays dependency-free |

### Build and test

| Tool | Role |
|---|---|
| `tsx` | run TypeScript directly (dev, tests, scripts) |
| `tsc` | typecheck and build the SDK (`dist/` + `.d.ts`) |
| `esbuild` | bundle the CLI and MCP server to a single JS file each |
| `node:test` | test runner |
| Python 3 + `cryptography` | independent reference verifier (proves two implementations agree) |

## The Attestation (the receipt)

A signed statement of *who did what, to whose data, under which consent and policy, at
what time*. It carries DIDs, references, and hashes only, never record content.

```json
{
  "schema":   "nexifuse.attest/v1",
  "id":       "att_01J8...",
  "actor":    { "did": "did:nxid:89b848ac-9f01-50f0-a595-02257dc6ab06", "role": "DOCTOR", "kind": "human" },
  "subject":  "did:nxid:a7374e83-128a-580f-8ae3-66588ddc078b",
  "resource": { "drawId": 4821, "fhir": ["Observation"] },
  "action":   "read",
  "purpose":  "treatment",
  "consent":  { "method": "patient-key", "grantRef": "draw:4821#did:nxid:89b848ac-9f01-50f0-a595-02257dc6ab06" },
  "scope":    { "fhir": ["Observation"], "minimumNecessary": true },
  "policy":   { "id": "default", "obligations": [] },
  "time":     { "issuedAt": "2026-07-21T09:09:00Z" },
  "proof":    { "jws": "eyJhbGciOiJFZERTQ...", "log": { "seq": 3, "prevHash": "...", "entryHash": "..." } }
}
```

Note what is *not* here: no name, no diagnosis, no record bytes. That is the "PHI-blind"
property, and it is enforced in code and tests.

## Record encryption (DID envelopes)

Each record is encrypted with a fresh one-time **AES-256-GCM** key. That content key is
then **wrapped separately for each authorized recipient**, using their DID public key
(RSA-OAEP-256 or X25519-HKDF-A256GCM).

| Operation | Effect |
|---|---|
| `seal`   | encrypt the record; wrap the key for the owner (and a standing emergency key) |
| `grant`  | add a wrapped key for the grantee (patient-signed) |
| `revoke` | remove the grantee's wrapped key |

There is no shared secret and no plaintext at rest. **Keys never touch the framework**:
signing and unwrapping are delegated to a `Signer` / `Decryptor` (Vault-backed in
production); the SDK holds a reference, not a key.

## Access: the two gates

A read must pass two independent checks, and is refused **before anything is decrypted**
if either fails (fail-closed):

1. **Consent** - a valid grant, signed by the patient with their own key.
2. **Envelope** - the caller holds a wrapped key for that record.

Reading your own record (subject == actor) is permitted by policy without a self-issued
grant. Emergency **break-glass** access uses a standing key but requires a recorded human
review, marks the receipt permanently as break-glass, and fires an alert.

## verify()

`verify(attestation, ctx)` runs seven checks, in order, and returns a structured verdict
(every check with pass/fail and a reason), never a bare boolean.

1. **shape & signature** - schema valid, actor DID resolves, JWS verifies over the canonical core
2. **log-inclusion** - the entry chains from `prevHash`; `entryHash` commits to this exact core + signature
3. **anchor** - only if present (or if policy requires it): Merkle inclusion under a notarized root
4. **consent** - the patient-signed grant was valid at `issuedAt`
5. **scope** - requested scope is a subset of what the grant authorized; minimum-necessary holds
6. **freshness** - `notBefore <= issuedAt <= expiresAt`, with configurable clock skew
7. **policy** - decision is `permit` and every obligation is discharged

verify() is the one open, copyable part, so a regulator or partner can check receipts
with zero trust in us. Two independent implementations (TypeScript and a Python reference)
reproduce every golden vector.

## Log, batch, and anchor

Receipts are written to a **local hash-chained log** (Certificate Transparency style), so
it is tamper-evident on its own and needs no chain. Periodically, a batch of receipts is
reduced to a **single Merkle root** (RFC 6962), and that one root is published on Midnight
mainnet. Only the 32-byte root goes on-chain: a hash over hashes, no PHI.

Verifying an anchor is free: read the root back from the contract's **public ledger state**
through the indexer. No wallet, no fee, no proof. If a receipt's batch root is on-chain and
its inclusion proof matches, the access is proven to have happened and to be unaltered.

## On-chain model

Almost nothing is on-chain. A site doing thousands of accesses per hour writes **zero**
chain transactions by default, and at most **one** anchor per batch. The chain is a notary
you visit occasionally, not a runtime dependency.

Two contracts on Midnight mainnet:

| Contract | Address | Holds |
|---|---|---|
| Permission | `c141c5a5...` | consent registry (grant / verify / revoke) |
| Anchor | `073cc85c...` | batched log roots only (`anchor_root`) |

Neither ever stores patient data.

### Third-party evidence

Committed under `evidence/`:

- Offline: `npm run verify:evidence` (signed-notary, demo notary key)
- On-chain bundles: `verifyEvidenceBundle()` accepts a `confirmOnChain` callback for your
  own witness read-back. No Midnight read-back or contract source ships in this release.

## The four surfaces

| Surface | Who | Form |
|---|---|---|
| SDK | app & integration devs | `@nexifuse/sdk` (TypeScript) |
| CLI | ops, CI/CD, reviewers | `nxf` |
| Agent tool | LLM agents | `@nexifuse/mcp` (MCP server) |
| Skill | agent frameworks | `skill/nexifuse-compliance` |

The SDK is the engine; the others are thin adapters. Logic is never duplicated.

## Integration

The engine talks to infrastructure through small ports, so the same logic runs on
different backends:

- `VaultTransit` / `VaultTransitClient` - Vault-backed signing/decryption (host sets `VAULT_ADDR` / `VAULT_TOKEN`)
- `DidKeyDirectory` - resolves a DID and its Vault-wrapped keys (host implements storage)
- `GrantStore` / `LogStore` / `RecordSource` - storage seams. The SDK ships in-memory
  versions and `FileLogStore` (JSONL, one writer process, no fsync: local use only)
- `AnchorPublisher` - `SignedAnchorPublisher` (offline notary), or `MidnightAnchorPublisher`
  with a `submit` the application supplies

`createVaultKeyAdapters(vault, dir)` builds the resolver, encryption keys, and
per-DID `signerFor` / `decryptorFor` factories. Database-backed storage adapters and an
authenticated HTTP router are planned after the preview; the host implements them today.

## Security tenets (enforced in code and tests)

- **Zero PHI egress** - attestations carry refs/hashes/codes only, never record bytes.
- **Fail closed** - missing/expired/revoked consent, unknown policy, unresolvable DID all deny, with a reason.
- **Minimum necessary** - `scope` is required; default is deny-all.
- **Keys never touch the framework** - signing/decryption delegated to Vault/enclave.
- **Identity from the session** - the acting DID is the authenticated caller, not a body field.
- **Agent containment** - per-agent DID; high-risk actions need an approval signed by an authorized reviewer, for that action on that record, used once; verification does not depend on the model.

## Quickstart

```ts
import { createLocalDeployment } from '@nexifuse/sdk';

const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human' });
const agent   = dep.registerIdentity({ did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT',   kind: 'agent' });
dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(...)' });
await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });

const nxf = dep.clientFor(agent);

// gated access -> the record (still encrypted) + a proof you accessed it compliantly
const { record, attestation } = await nxf.access({
  subject: patient.did,
  resource: { drawId: 1423, recordType: 'laboratory' },
  purpose: 'treatment',
  scope: { fhir: ['Observation'] },
});

// anyone, later, with no trust in us and no PHI
const verdict = await nxf.selfVerify(attestation);   // { ok: true, checks: [...] }
```

See `examples/` for runnable offline flows.
