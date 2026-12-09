<!-- Generated from the repo root README.md with absolute links for npm. Edit the root README, then regenerate. -->
# NexiFuse-SDK

**The receipt layer for provable, PHI‑blind compliance.**

> **Developer preview.** Everything here runs locally with synthetic data. It is not a
> production healthcare deployment, and the SDK alone does not make a system HIPAA- or
> EU AI Act-compliant. See [What works where](#what-works-where) and [Limits](#limits-of-this-preview).

NexiFuse lets *any actor* - a hospital system, a clinician tool, or an LLM agent -
**prove that a data access or action was done safely and compliantly**, and lets
*anyone* verify that proof later **without ever seeing the patient data**.

The unit of value is one primitive - the **Attestation**: a small, signed,
tamper‑evident receipt that says *"actor X did action Y on resource Z, under
consent C and policy P, at time T,"* verifiable offline by anyone. It is recorded
in a **local** hash‑chained log, with an **optional** on‑chain anchor only when an
outside party must verify it. Most attestations never touch a chain.

> One engine, four front doors. **The SDK is the engine; the CLI, the MCP server,
> and the Skill are thin adapters over it.** Logic is never forked across surfaces.

It is also **DID-keyed encryption middleware**: sensitive data is envelope-encrypted
with a per-record AES key that is wrapped to each recipient **DID's public key** (grant =
add a DID envelope, revoke = drop it), and every seal/grant/read/revoke mints an
attestation. See [`examples/clinic-visit.mts`](https://github.com/nexifuse/nexifuse-sdk/blob/main/examples/clinic-visit.mts).

| Surface | Who | Form |
|---|---|---|
| **SDK** | app & integration devs | `@nexifuse/sdk` (TypeScript) |
| **CLI** | ops, CI/CD, security reviewers | `nxf` |
| **Agent tool** | LLM agents | `@nexifuse/mcp` (MCP server) |
| **Skill** | agent frameworks | `skill/nexifuse-compliance` |

---

## Install

Requires Node.js 22 or later.

```bash
npm install @nexifuse/sdk          # the engine (no third-party runtime dependencies)
npm install -g @nexifuse/cli       # nxf
npm install -g @nexifuse/mcp       # nexifuse-mcp, a stdio MCP server for agents
```

## Three lines to a verified attestation

```ts
import { createLocalDeployment } from '@nexifuse/sdk';

// createLocalDeployment() runs the whole stack in-process with synthetic data:
// no account, no network, no blockchain wallet.
const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human' });
const agent   = dep.registerIdentity({ did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT',   kind: 'agent' });
dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(...)' });
await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });

const nxf = dep.clientFor(agent);

// 1) gated access -> record (still encrypted) + a proof you accessed it compliantly
const { record, attestation } = await nxf.access({
  subject: patient.did,
  resource: { drawId: 1423, recordType: 'laboratory' },
  purpose: 'treatment',
  scope: { fhir: ['Observation'] },        // minimum necessary; default is deny-all
});

// 2) anyone, later, with no trust in us and no PHI
const verdict = await nxf.selfVerify(attestation);   // { ok: true, checks: [...] }
```

Every person, agent and service is named by an **NXID**, a permanent `did:nxid:<uuid>`
identifier that carries no personal data. Its keys can be rotated without changing it.
See [docs/did-nxid.md](https://github.com/nexifuse/nexifuse-sdk/blob/main/docs/did-nxid.md).

## What verify() proves (offline, fail‑closed, in order)

`verify(attestation, ctx) -> { ok, checks[], reasons[] }`

1. **shape & signature** - schema valid; actor DID resolves; actor JWS verifies over the canonical core *(authenticity + non‑repudiation)*
2. **log‑inclusion** - the entry chains from `prevHash`; `entryHash` commits to this exact core+signature *(tamper‑evidence, local, no chain)*
3. **anchor** - *only if present* (or if policy requires it): Merkle inclusion under a notarized root *(cross‑org / long‑term)*
4. **consent** - the patient‑signed grant was valid **at issuedAt** (present, not expired, not revoked‑before)
5. **scope** - requested scope ⊆ what the grant authorized; minimum‑necessary holds
6. **freshness** - `notBefore ≤ issuedAt ≤ expiresAt`, with configurable clock skew
7. **policy** - decision is `permit` and every obligation is discharged (break‑glass / high‑risk need an approval from a reviewer in `authorizedReviewers`, naming this action and record, valid at issuedAt)

The verdict is structured (every check with pass/fail + reason), never a bare boolean.

## What goes on‑chain - and what doesn't

**Default: nothing per‑action.** Tamper‑evidence is *local* - an actor signature plus
an append‑only, hash‑chained log (à la Certificate Transparency), verifiable offline.

| Concern | Mechanism | On‑chain? |
|---|---|---|
| Authenticity / non‑repudiation | actor signature | No |
| Tamper‑evidence (same trust domain) | local hash‑chained log | No |
| Per‑access audit | local append‑only log -> SIEM | No |
| Consent a patient proves to a 3rd party | patient‑signed grant | Signature, not a write |
| Cross‑org / "don't trust the hospital's log" | **batched Merkle root** anchored to Midnight | Yes - one root per batch, opt‑in |
| Long‑term third‑party timestamping | same anchor (or RFC 3161 TSA) | Yes - opt‑in |

A site doing 10k accesses/hour writes **zero** chain transactions by default, and at
most **one** anchor per batch. The chain is a notary you visit occasionally, not the
filesystem and never a liveness dependency.

## HIPAA §164.312 Technical Safeguards

Receipts are audit **evidence**. They support the safeguards below, but compliance
depends on the whole system you deploy, its policies and its operation. Review any
compliance claim for your own deployment.

| Safeguard | How NexiFuse supports it |
|---|---|
| Access control (a)(1) | DID + role + scoped capability; **deny‑by‑default** |
| Audit controls (b) | every access/action emits a persisted, tamper‑evident attestation |
| Integrity (c)(1) | hash‑chained log + actor signature detect any alteration; optional anchor for outside parties |
| Person/entity auth (d) | actor DID + signature verified on every attestation |
| Transmission security (e)(1) | records E2E‑encrypted; **PHI never traverses NexiFuse** (refs/hashes/codes only) |

## Safety tenets (enforced in code & tests)

- **Zero PHI egress.** Attestations carry refs/hashes/codes only - never record bytes. (`test/no-phi-egress.test.ts`)
- **Fail closed.** Missing/expired/revoked consent, unknown policy, unresolvable DID -> **deny**, with a reason.
- **Minimum necessary.** `scope` is required; default is deny‑all.
- **Keys never touch the framework.** Signing is delegated to a `Signer` (Vault/enclave); the SDK holds a reference, not a key. For production, use `VaultTransitClient.fromEnv()` + `createVaultKeyAdapters()` (host sets `VAULT_*`; SDK owns transit + RSA recover).
- **Agent containment.** Per‑agent DID; high‑risk actions (`write`/`grant`/`revoke`/`break‑glass`) require an approval signed by a human reviewer you list (`authorizedReviewers`; never an agent), for that action on that record, before it expires, and each approval is accepted once; verification does not depend on the model.

## What works where

| Feature | Offline | Needs a Hub | Needs Midnight |
|---|---|---|---|
| Issue and verify receipts, consent, policy, approvals | ✓ | | |
| Envelope encryption to recipient DIDs (seal / grant / read / revoke) | ✓ | | |
| Hash-chained audit log, Merkle batching | ✓ | | |
| Signed-notary anchors and evidence bundles | ✓ | | |
| FHIR AuditEvent and W3C receipt-credential export | ✓ | | |
| Vault Transit signing (`VaultTransitClient`) | | your Vault | |
| `nxf` CLI and `nexifuse-mcp` (local workspace) | ✓ | | |
| CLI / MCP against a production Hub | | not in this release | |
| On-chain anchors (`MidnightAnchorPublisher`) | | | ✓, your app supplies `submit` |

## Limits of this preview

- **Midnight anchoring is an interface.** `MidnightAnchorPublisher` posts only a Merkle
  root, but the code that submits it, and the anchoring contract and its proving
  configuration, are not part of this release. You cannot deploy an equivalent contract
  from this repository alone. To check an on-chain anchor, pass your own
  `confirmOnChain` to `verifyEvidenceBundle()`.
- **Proof servers see private inputs.** Putting only hashes on the chain does not make
  proving private. Use a proof server you control or explicitly trust.
- **Demo keys are demo keys.** `createLocalDeployment()`, the CLI workspace, the
  evidence bundle and the web verifier's demos use fixed or locally generated keys. A
  passing demo check shows the verification works; it does not show that a real issuer
  is trusted. Trust comes from the DID resolver and issuer list *you* supply.
- **Storage.** The bundled stores are in-memory, plus `FileLogStore` and the CLI's file
  workspace for local use: one writer process, no fsync, so a crash can lose the last
  write. Production database adapters are planned.
- **No HTTP router.** An authenticated router for hosts is planned. The web verifier in
  `apps/verify-web` is a verification front end only.
- **FHIR / VC export** produces standard-shaped records. It is not a claim of full EHR
  interoperability or clinical correctness.

## Repository layout

```
packages/sdk/   @nexifuse/sdk   - the engine (schema, crypto, log, consent, policy, anchor, issue, verify, client)
packages/cli/   @nexifuse/cli   - nxf (thin)
packages/mcp/   @nexifuse/mcp   - zero-dep stdio MCP server (thin)
skill/          nexifuse-compliance - agent operating contract for the MCP tools
vectors/        golden and third-party test vectors (see NOTICE)
conformance/    independent Python reference verifier (proves two impls agree)
docs/           the did:nxid method
apps/           verify-web - the web front door (paste a bundle, get a verdict)
evidence/       a reproducible signed-notary evidence bundle (synthetic, demo keys)
deploy/         self-hosted proof-server templates (localhost, or TLS gateway)
examples/       hospital ETL job; LLM triage agent; clinic-visit (DID encryption)
scripts/        vectors, evidence, SBOM, API-surface gate, signed releases
```

## Develop

```bash
npm ci
npm test               # TypeScript suite (golden vectors, adversarial, no-PHI-egress); not the Python verifier
npm run test:coverage  # the same TS suite, gated at 96% lines / 91% branches / 92% functions
npm run lint           # ESLint (strict, type-aware); engine rules are errors, not warnings
npm run typecheck      # every .ts/.mts, including tests and scripts
npm run api:check      # the public API matches packages/sdk/api-surface.json
npm run smoke          # nxf selftest: in-memory happy path + fail-closed
npm run conformance:py # independent Python verifier reproduces every golden verdict (pip install cryptography)
npm run build          # sdk -> tsc (dist + .d.ts); cli/mcp -> one bundled JS file each
npm run pack:smoke     # install the packed packages into an empty project and run them
npm run sbom           # sbom.json, with licenses (0 runtime deps)
npm run gen:vectors    # regenerate golden vectors deterministically
npm run gen:evidence   # regenerate the offline signed-notary evidence bundle
npm run verify:evidence              # third party: receipt → root → notary anchor
npm run verify:evidence:reproducible # regenerating from source gives the same bytes
```

Run a surface:

```bash
npm run nxf -- demo                            # CLI walkthrough
npm run nxf -- attest verify ./att.json        # exit 0 = compliant
npm run mcp                                     # MCP server (stdio)
npx tsx apps/verify-web/server.ts              # web verifier, :8787 (GET /api/demos, POST /api/verify)
```

`scripts/release.ts` produces signed, reproducible releases (`sign` / `verify` / `keygen` /
`repro`). Verify a release against `release/RELEASE-PUBKEY.pem`, and check that key
against the copy published with the GitHub release.

## Contributing, security, license

- [CONTRIBUTING.md](https://github.com/nexifuse/nexifuse-sdk/blob/main/CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](https://github.com/nexifuse/nexifuse-sdk/blob/main/CODE_OF_CONDUCT.md)
- Report vulnerabilities privately: [SECURITY.md](https://github.com/nexifuse/nexifuse-sdk/blob/main/SECURITY.md)
- Apache License 2.0 ([LICENSE](https://github.com/nexifuse/nexifuse-sdk/blob/main/LICENSE)); third-party test data is credited in [NOTICE](https://github.com/nexifuse/nexifuse-sdk/blob/main/NOTICE).
