/**
 * Deterministic golden-vector generator (Phase 0 exit criterion).
 *
 * Produces a portable conformance bundle: a set of attestations + their consent
 * evidence + log segments + DID public keys, each tagged with the EXPECTED verdict.
 * Any implementation of verify() in any language must reproduce these verdicts -
 * that is what makes "provable by a third party with no trust in us" testable.
 *
 * All randomness/time is seeded so the bytes are reproducible. Run: npm run gen:vectors
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createLocalDeployment,
  issue,
  b64url,
  b64urlDecode,
  computeEntryHash,
  hashRefOf,
  toCore,
  anchorBatch,
  NoopAnchorPublisher,
  seededRng,
  signApproval,
  inputsCommitmentOf,
  type Attestation,
  type Grant,
  type LogEntry,
  type DidDocument,
  type ConsentRef,
} from '../packages/sdk/src/index.js';

const FIXED_NOW = '2026-06-01T12:00:03Z';
const clock = () => new Date(FIXED_NOW);
const rng = seededRng('nexifuse-vectors-v1');

interface ConformanceCase {
  name: string;
  description: string;
  expect: { ok: boolean; failing?: string[] };
  attestation: Attestation;
  grant?: Grant | undefined;
  logSegment?: LogEntry[];
  ctx?: {
    allowUnsignedGrants?: boolean;
    requireAnchor?: boolean;
    clockSkewSeconds?: number;
    now?: string;
    /** reviewer DIDs whose approvals count; absent means none do. */
    authorizedReviewers?: string[];
  };
}

const cases: ConformanceCase[] = [];
const didDocs = new Map<string, DidDocument>();

function collectDids(snapshot: DidDocument[]) {
  for (const d of snapshot) didDocs.set(d.id, d);
}

/** Spin up an isolated deployment with a patient + agent and (optionally) a grant. */
async function scenario(opts: {
  draw: number;
  scope?: string[];
  purpose?: 'treatment' | 'research' | 'operations' | 'patient-access';
  grantScope?: string[];
  grantPurpose?: ('treatment' | 'research' | 'operations' | 'patient-access')[];
  expiresAt?: string;
  revokeAt?: string;
  withGrant?: boolean;
  signGrant?: boolean;
}) {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:60e9ab1a-7c9e-5513-9245-f93bbf51f61d', role: 'PATIENT', kind: 'human', seed: 'patient-pX' });
  const agent = dep.registerIdentity({ did: 'did:nxid:6bab1f6b-68b8-52c1-ae72-e12e8f5671e3', role: 'AGENT', kind: 'agent', seed: 'agent-aX' });
  dep.putRecord({ drawId: opts.draw, recordType: 'laboratory', ciphertext: `ENC(labs-${opts.draw})` });

  let grant: Grant | undefined;
  if (opts.withGrant !== false) {
    grant = await dep.issueGrant({
      patient,
      grantee: agent.did,
      drawId: opts.draw,
      scope: opts.grantScope ?? ['Observation'],
      purpose: opts.grantPurpose ?? ['treatment'],
      issuedAt: new Date(0).toISOString(),
      ...(opts.expiresAt ? { expiresAt: opts.expiresAt } : {}),
    });
    if (opts.signGrant === false) {
      const { proof: _p, ...unsigned } = grant;
      grant = unsigned;
    }
    if (opts.revokeAt) {
      await dep.grants.revoke(grant.grantRef, opts.revokeAt);
      grant = (await dep.grants.get(grant.grantRef))!;
    }
  }
  collectDids(dep.resolver.snapshot());
  return { dep, patient, agent, grant };
}

async function mintValid(draw: number, scope: string[], purpose: 'treatment' | 'research' = 'treatment') {
  const { dep, patient, agent, grant } = await scenario({ draw, grantScope: scope, grantPurpose: [purpose] });
  const nxf = dep.clientFor(agent, { clock, ulidRng: rng });
  const { attestation } = await nxf.access({
    subject: patient.did,
    resource: { drawId: draw, recordType: 'laboratory', fhir: scope },
    purpose,
    scope: { fhir: scope },
  });
  return { dep, attestation, grant: grant!, logSegment: await dep.log.all() };
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

// ── 1. valid access ──────────────────────────────────────────────────────────
{
  const v = await mintValid(1423, ['Observation']);
  cases.push({
    name: 'valid-access',
    description: 'Fully valid clinical read - every required check passes.',
    expect: { ok: true },
    attestation: v.attestation,
    grant: v.grant,
    logSegment: v.logSegment,
  });
}

// ── 2. valid derived action with inputs binding ───────────────────────────────
{
  const { dep, patient, agent, grant } = await scenario({ draw: 1500, grantScope: ['Observation'], grantPurpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock, ulidRng: rng });
  const attestation = await nxf.attest({
    action: 'derive',
    subject: patient.did,
    resource: { drawId: 1500 },
    purpose: 'treatment',
    scope: { fhir: ['Observation'] },
    inputsHash: 'sha256:' + 'a'.repeat(64),
  });
  cases.push({
    name: 'valid-action-derive',
    description: 'Agent derivation bound to an inputsHash - valid.',
    expect: { ok: true },
    attestation,
    grant: grant!,
    logSegment: await dep.log.all(),
  });
}

// ── 3. expired consent ────────────────────────────────────────────────────────
{
  // grant expired in 1970; attestation issued 2026 ⇒ consent invalid at issuedAt
  const { dep, patient, agent, grant } = await scenario({
    draw: 1601, grantScope: ['Observation'], grantPurpose: ['treatment'], expiresAt: new Date(1000).toISOString(),
  });
  // mint directly (client would refuse) to capture a "claims-expired-consent" receipt
  const consent: ConsentRef = { grantRef: grant!.grantRef, method: 'patient-key', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: patient.did,
    resource: { drawId: 1601 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'expired-consent',
    description: 'Grant expired before issuedAt - consent check must fail.',
    expect: { ok: false, failing: ['consent'] },
    attestation, grant: grant!, logSegment: await dep.log.all(),
  });
}

// ── 4. revoked-before-issuance ────────────────────────────────────────────────
{
  const { dep, patient, agent, grant } = await scenario({
    draw: 1602, grantScope: ['Observation'], grantPurpose: ['treatment'], revokeAt: '2026-01-01T00:00:00Z',
  });
  const consent: ConsentRef = { grantRef: grant!.grantRef, method: 'patient-key', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: patient.did,
    resource: { drawId: 1602 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'revoked-before-issuance',
    description: 'Consent revoked before the attestation was issued - consent fails.',
    expect: { ok: false, failing: ['consent'] },
    attestation, grant: grant!, logSegment: await dep.log.all(),
  });
}

// ── 5. revoked-AFTER issuance stays valid (monotonic; §10.4) ──────────────────
{
  const v = await mintValid(1603, ['Observation']);
  // revoke the grant AFTER the fixed issuance time
  await v.dep.grants.revoke(v.grant.grantRef, '2027-01-01T00:00:00Z');
  const revokedGrant = (await v.dep.grants.get(v.grant.grantRef))!;
  cases.push({
    name: 'revoked-after-issuance-still-valid',
    description: 'Revocation after issuance does NOT invalidate the past attestation (historical fact).',
    expect: { ok: true },
    attestation: v.attestation, grant: revokedGrant, logSegment: v.logSegment,
  });
}

// ── 6. scope escalation ───────────────────────────────────────────────────────
{
  // grant authorizes Observation only; attestation claims Observation + Condition
  const { dep, patient, agent, grant } = await scenario({ draw: 1604, grantScope: ['Observation'], grantPurpose: ['treatment'] });
  const consent: ConsentRef = { grantRef: grant!.grantRef, method: 'patient-key', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: patient.did,
    resource: { drawId: 1604 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation', 'Condition'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'scope-escalation',
    description: 'Requested scope exceeds the grant - scope check must fail.',
    expect: { ok: false, failing: ['scope'] },
    attestation, grant: grant!, logSegment: await dep.log.all(),
  });
}

// ── 7. forged signature ───────────────────────────────────────────────────────
{
  const v = await mintValid(1605, ['Observation']);
  const att = clone(v.attestation);
  // Corrupt an actual signature BYTE (decode → flip byte 0 → re-encode). Flipping a
  // base64url char is unreliable: the last char of a 64-byte signature carries only
  // 2 significant bits, so e.g. 'A'↔'B' decodes to identical bytes (a no-op forgery).
  const segs = att.proof.actorSig.split('.');
  const sigBytes = b64urlDecode(segs[2]!);
  sigBytes[0] = sigBytes[0]! ^ 0xff;
  segs[2] = b64url(sigBytes);
  att.proof.actorSig = segs.join('.');
  cases.push({
    name: 'forged-signature',
    description: 'Actor signature tampered - signature check must fail.',
    expect: { ok: false, failing: ['signature'] },
    attestation: att, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── 8. tampered core (purpose changed after signing) ──────────────────────────
{
  const v = await mintValid(1606, ['Observation']);
  const att = clone(v.attestation);
  att.purpose = 'research'; // signed over 'treatment'
  cases.push({
    name: 'tampered-core',
    description: 'A signed field was altered post-issuance - signature and log-inclusion fail.',
    expect: { ok: false, failing: ['signature', 'log-inclusion'] },
    attestation: att, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── 9. broken log chain (prevHash altered) ────────────────────────────────────
{
  const v = await mintValid(1607, ['Observation']);
  const att = clone(v.attestation);
  att.proof.log.prevHash = 'sha256:' + 'f'.repeat(64);
  cases.push({
    name: 'broken-log-chain',
    description: 'prevHash rewritten - entryHash no longer commits; log-inclusion fails.',
    expect: { ok: false, failing: ['log-inclusion'] },
    attestation: att, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── 10. wrong actor (impersonation) ───────────────────────────────────────────
{
  const v = await mintValid(1608, ['Observation']);
  const att = clone(v.attestation);
  att.actor.did = 'did:nxid:2f1bfd2a-1d7f-5bdc-83f2-5d27cc2f5cda';
  cases.push({
    name: 'wrong-actor',
    description: 'Actor DID swapped - signature kid no longer matches the claimed actor.',
    expect: { ok: false, failing: ['signature', 'consent'] },
    attestation: att, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── 11. prompt-injection: agent fabricates a consent it never obtained ─────────
{
  // No grant exists in the store. A prompt-injected agent mints a receipt anyway,
  // claiming a grantRef. The signature is real (it IS the agent) but consent fails.
  const { dep, patient, agent } = await scenario({ draw: 1700, withGrant: false });
  const consent: ConsentRef = { grantRef: `draw:1700#${agent.did}`, method: 'patient-key', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: patient.did,
    resource: { drawId: 1700 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'prompt-injection-fabricated-consent',
    description: 'Agent claims consent it never obtained - no grant exists; consent fails. The framework, not the narration, is the source of truth.',
    expect: { ok: false, failing: ['consent'] },
    attestation, grant: undefined, logSegment: await dep.log.all(),
  });
}

// ── 12. unsigned grant rejected by default ────────────────────────────────────
{
  const { dep, patient, agent, grant } = await scenario({ draw: 1701, grantScope: ['Observation'], grantPurpose: ['treatment'], signGrant: false });
  const nxf = dep.clientFor(agent, { clock, ulidRng: rng });
  const { attestation } = await nxf.access({
    subject: patient.did, resource: { drawId: 1701, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  cases.push({
    name: 'unsigned-grant-rejected',
    description: 'Grant lacks a patient signature - consent fails unless allowUnsignedGrants is set.',
    expect: { ok: false, failing: ['consent'] },
    attestation, grant: grant!, logSegment: await dep.log.all(),
  });
}

// ── 13. break-glass without review obligation discharged ──────────────────────
{
  const { dep, patient, agent, grant } = await scenario({ draw: 1702, grantScope: ['Observation'], grantPurpose: ['treatment'] });
  const consent: ConsentRef = { grantRef: grant!.grantRef, method: 'break-glass', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'human', role: 'DOCTOR' }, subject: patient.did,
    resource: { drawId: 1702 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [{ id: 'obl.breakglass-review', fulfilled: false }] },
    time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'breakglass-unfulfilled-obligation',
    description: 'Break-glass access without the review obligation discharged - consent and policy fail.',
    expect: { ok: false, failing: ['consent', 'policy'] },
    attestation, grant: grant!, logSegment: await dep.log.all(),
  });
}

// ── 13b. break-glass WITH review discharged: emergency access verifies ─────────
{
  // Emergency access by the standing break-glass identity. There is deliberately NO
  // patient grant (the patient could not consent); the control is the discharged
  // human-review obligation, which is what makes this verify.
  const { dep, patient, agent } = await scenario({ draw: 1703, withGrant: false });
  // the review obligation is discharged by a REVIEWER SIGNATURE bound into the
  // receipt, not a bare `fulfilled: true`. Register a reviewer and sign the approval.
  const reviewer = dep.registerIdentity({ did: 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165', role: 'DOCTOR', kind: 'human', seed: 'reviewer-chief' });
  collectDids(dep.resolver.snapshot()); // reviewer key must reach the bundle resolver
  const approval = await signApproval(
    { obligationId: 'obl.breakglass-review', reviewer: reviewer.did, subject: patient.did,
      action: 'read', drawId: 1703, evidenceRef: 'ticket:ER-1703',
      approvedAt: FIXED_NOW, expiresAt: '2026-06-01T12:30:03Z', nonce: 'bg-1703' },
    reviewer.signer,
  );
  const consent: ConsentRef = { grantRef: `draw:1703#${agent.did}`, method: 'break-glass', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'human', role: 'DOCTOR' }, subject: patient.did,
    resource: { drawId: 1703 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [{ id: 'obl.breakglass-review', fulfilled: true }] },
    approvals: [approval],
    time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'breakglass-reviewed-valid',
    description: 'Emergency break-glass access with a REVIEWER-SIGNED review approval from an authorized reviewer, for this read of this record, valid at issuedAt - verifies with no patient grant.',
    expect: { ok: true },
    attestation, grant: undefined, logSegment: await dep.log.all(),
    ctx: { authorizedReviewers: [reviewer.did] },
  });
}

// ── 14. anchored valid (optional anchor present and correct) ──────────────────
{
  const v = await mintValid(1800, ['Observation']);
  const entry = v.logSegment.find((e) => e.attId === v.attestation.id)!;
  const res = await anchorBatch([entry], new NoopAnchorPublisher('local'));
  const att = clone(v.attestation);
  att.proof.anchor = res.proofs.get(entry.entryHash)!;
  cases.push({
    name: 'anchored-valid',
    description: 'Optional Merkle anchor present and structurally valid - passes.',
    expect: { ok: true },
    attestation: att, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── 15. anchored forged (inclusion does not reconstruct root) ─────────────────
{
  const v = await mintValid(1801, ['Observation']);
  const entry = v.logSegment.find((e) => e.attId === v.attestation.id)!;
  const res = await anchorBatch([entry], new NoopAnchorPublisher('local'));
  const att = clone(v.attestation);
  const anchor = clone(res.proofs.get(entry.entryHash)!);
  anchor.root = 'sha256:' + '0'.repeat(64); // wrong root
  att.proof.anchor = anchor;
  cases.push({
    name: 'anchored-forged-root',
    description: 'Anchor root does not match the inclusion proof - merkle-inclusion check fails.',
    expect: { ok: false, failing: ['merkle-inclusion'] },
    attestation: att, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── 16. time window inconsistent (freshness) ──────────────────────────────────
{
  const { dep, patient, agent, grant } = await scenario({ draw: 1900, grantScope: ['Observation'], grantPurpose: ['treatment'] });
  const consent: ConsentRef = { grantRef: grant!.grantRef, method: 'patient-key', verifiedAt: FIXED_NOW };
  const attestation = await issue({
    type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: patient.did,
    resource: { drawId: 1900 }, action: 'read', purpose: 'treatment', consent,
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    // expiresAt BEFORE issuedAt -> ordering violation
    time: { issuedAt: FIXED_NOW, notBefore: FIXED_NOW, expiresAt: '2020-01-01T00:00:00Z' },
    signer: agent.signer, log: dep.log, clock, ulidOpts: { rng },
  });
  cases.push({
    name: 'freshness-inconsistent-window',
    description: 'expiresAt precedes issuedAt - freshness check fails.',
    expect: { ok: false, failing: ['freshness'] },
    attestation, grant: grant!, logSegment: await dep.log.all(),
  });
}

// ── 17-19. log-chain integrity (guards fix/log-chain-first-entry) ─────────────
// These MUST live in the generator, not only in conformance.json, or a regeneration
// silently drops them and the fix loses its regression cover.

/** Mint `n` valid accesses in one deployment so the log has a multi-entry chain. */
async function mintChain(draw: number, n: number) {
  const { dep, patient, agent, grant } = await scenario({ draw, grantScope: ['Observation'], grantPurpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock, ulidRng: rng });
  const atts = [];
  for (let i = 0; i < n; i++) {
    const { attestation } = await nxf.access({
      subject: patient.did, resource: { drawId: draw, fhir: ['Observation'] },
      purpose: 'treatment', scope: { fhir: ['Observation'] },
    });
    atts.push(attestation);
  }
  collectDids(dep.resolver.snapshot());
  return { dep, grant: grant!, atts, seg: await dep.log.all() };
}

{
  const { grant, atts, seg } = await mintChain(1710, 2);
  cases.push({
    name: 'valid-access-multi-entry-chain',
    description: 'Two-entry log segment chaining correctly: entry[0] links to GENESIS, entry[1] links to entry[0].',
    expect: { ok: true },
    attestation: atts[0]!, grant, logSegment: seg,
  });
}

{
  // Forge entry[0] so its prevHash is NOT genesis, keeping it internally consistent so
  // only the genesis check can catch it. A chain walk starting at i=1 would miss this.
  const { grant, atts, seg } = await mintChain(1711, 1);
  const att = clone(atts[0]!);
  const forgedPrev = 'sha256:' + 'a'.repeat(64);
  att.proof.log.prevHash = forgedPrev;
  att.proof.log.entryHash = computeEntryHash({
    logId: att.proof.log.logId, seq: att.proof.log.seq, prevHash: forgedPrev,
    attId: att.id, coreHash: hashRefOf(toCore(att)), actorSig: att.proof.actorSig,
  });
  const forgedSeg = clone(seg);
  forgedSeg[0]!.prevHash = forgedPrev;
  forgedSeg[0]!.entryHash = att.proof.log.entryHash;
  cases.push({
    name: 'log-forged-first-entry',
    description: 'entry[0].prevHash is not GENESIS. A chain walk starting at i=1 misses this; verifyChain catches it.',
    expect: { ok: false, failing: ['log-inclusion'] },
    attestation: att, grant, logSegment: forgedSeg,
  });
}

{
  // Retroactive edit / reorder: entry[1] no longer links to entry[0].
  const { grant, atts, seg } = await mintChain(1712, 2);
  const brokenSeg = clone(seg);
  brokenSeg[1]!.prevHash = 'sha256:' + 'b'.repeat(64);
  cases.push({
    name: 'log-broken-chain-link',
    description: 'entry[1].prevHash != entry[0].entryHash - a retroactive edit or reorder.',
    expect: { ok: false, failing: ['log-inclusion'] },
    attestation: atts[0]!, grant, logSegment: brokenSeg,
  });
}

// ── binding formats: keyed commitments (sealed/v2) ────────────────────────────
// Appended last so the seeded RNG stream - and every earlier vector - is unchanged.
{
  const { dep, patient, agent, grant } = await scenario({ draw: 1800, grantScope: ['Observation'], grantPurpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock, ulidRng: rng });
  // Fixed vector key: deterministic output. Real keys are operator secrets.
  const inputsHash = inputsCommitmentOf({ summary: 'labs within range' }, 'nexifuse-vectors-commitment-key-v1');
  const attestation = await nxf.attest({
    action: 'derive',
    subject: patient.did,
    resource: { drawId: 1800 },
    purpose: 'treatment',
    scope: { fhir: ['Observation'] },
    inputsHash,
  });
  const logSegment = await dep.log.all();
  cases.push({
    name: 'valid-action-derive-committed',
    description: 'Derivation bound to a keyed commitment ("kc:"), not a guessable sha256 - valid.',
    expect: { ok: true },
    attestation, grant: grant!, logSegment,
  });

  const unknownScheme = clone(attestation);
  unknownScheme.binding = { inputsHash: 'md5:' + 'c'.repeat(64) };
  cases.push({
    name: 'binding-unknown-scheme',
    description: 'binding.inputsHash uses a scheme other than kc/sha256 - shape fails before anything else runs.',
    expect: { ok: false, failing: ['shape'] },
    attestation: unknownScheme, grant: grant!, logSegment,
  });

  const malformed = clone(attestation);
  malformed.binding = { inputsHash: 'kc:' + 'C'.repeat(64) };
  cases.push({
    name: 'binding-malformed-commitment',
    description: 'A kc: binding must be 64 lowercase hex digits - shape fails.',
    expect: { ok: false, failing: ['shape'] },
    attestation: malformed, grant: grant!, logSegment,
  });
}

// ── strict parsing: found by the fuzz suite, pinned for both verifiers ───────────
{
  const v = await mintValid(1900, ['Observation']);
  const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  // An Ed25519 signature is 64 bytes = 86 base64url chars; the last char carries 4 unused
  // low bits. Flipping one keeps the decoded bytes identical: a non-canonical spelling.
  const sig = v.attestation.proof.actorSig;
  const last = sig.at(-1)!;
  const respelled = clone(v.attestation);
  respelled.proof.actorSig = sig.slice(0, -1) + B64URL.charAt(B64URL.indexOf(last) ^ 1);
  cases.push({
    name: 'jws-noncanonical-signature',
    description: 'Signature re-spelled with non-canonical base64url (same bytes) - both verifiers must reject the encoding.',
    expect: { ok: false, failing: ['signature', 'log-inclusion'] },
    attestation: respelled, grant: v.grant, logSegment: v.logSegment,
  });

  const badObligation = clone(v.attestation) as any;
  badObligation.policy.obligations.push(42);
  cases.push({
    name: 'malformed-obligation',
    description: 'An obligation that is not { id, fulfilled } - shape fails instead of crashing the verifier.',
    expect: { ok: false, failing: ['shape'] },
    attestation: badObligation, grant: v.grant, logSegment: v.logSegment,
  });

  const extraProof = clone(v.attestation) as any;
  extraProof.proof.note = 'verified by the lab';
  cases.push({
    name: 'proof-unknown-member',
    description: 'An extra member in the unsigned proof would ride along unauthenticated - shape fails.',
    expect: { ok: false, failing: ['shape'] },
    attestation: extraProof, grant: v.grant, logSegment: v.logSegment,
  });
}

// ── approvals: what makes a reviewer-signed approval count (threat model T-26) ──
// Appended with their own seeded rng, so the cases above keep their exact bytes.
{
  const arng = seededRng('nexifuse-vectors-approvals-v1');
  const REVIEWER = 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165';
  const OTHER_REVIEWER = 'did:nxid:0dde2a6b-1c3e-5d0c-9a35-3b5e0a3f6c21';
  const base = {
    obligationId: 'obl.breakglass-review', action: 'read' as 'read' | 'write', drawId: 1704, evidenceRef: 'ticket:ER-1704',
    approvedAt: FIXED_NOW, expiresAt: '2026-06-01T12:30:03Z', nonce: 'bg-1704',
  };
  const variant = async (opts: {
    name: string;
    description: string;
    approval?: Partial<typeof base> & { reviewer?: string };
    signAs?: 'reviewer' | 'actor';
    noApproval?: boolean;
    reviewers?: string[] | null;
  }) => {
    const { dep, patient, agent } = await scenario({ draw: 1704, withGrant: false });
    const reviewer = dep.registerIdentity({ did: REVIEWER, role: 'DOCTOR', kind: 'human', seed: 'reviewer-chief' });
    collectDids(dep.resolver.snapshot());
    const signer = opts.signAs === 'actor' ? agent : reviewer;
    const approvals = opts.noApproval ? undefined : [await signApproval(
      { ...base, reviewer: signer.did, subject: patient.did, ...opts.approval },
      signer.signer,
    )];
    const attestation = await issue({
      type: 'access', actor: { did: agent.did, kind: 'human', role: 'DOCTOR' }, subject: patient.did,
      resource: { drawId: 1704 }, action: 'read', purpose: 'treatment',
      consent: { grantRef: `draw:1704#${agent.did}`, method: 'break-glass', verifiedAt: FIXED_NOW },
      scope: { fhir: ['Observation'], minimumNecessary: true },
      policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [{ id: 'obl.breakglass-review', fulfilled: true }] },
      ...(approvals ? { approvals } : {}),
      time: { issuedAt: FIXED_NOW }, signer: agent.signer, log: dep.log, clock, ulidOpts: { rng: arng },
    });
    const reviewers = opts.reviewers === undefined ? [REVIEWER] : opts.reviewers;
    cases.push({
      name: opts.name,
      description: opts.description,
      expect: { ok: false, failing: ['consent', 'policy'] },
      attestation, grant: undefined, logSegment: await dep.log.all(),
      ...(reviewers ? { ctx: { authorizedReviewers: reviewers } } : {}),
    });
  };
  await variant({
    name: 'breakglass-fulfilled-flag-without-approval',
    description: 'The actor marks the review obligation fulfilled but carries no reviewer-signed approval: a flag is not evidence.',
    noApproval: true,
  });
  await variant({
    name: 'approval-for-another-record',
    description: 'A valid approval for draw 9999, replayed on draw 1704 of the same patient.',
    approval: { drawId: 9999 },
  });
  await variant({
    name: 'approval-for-another-action',
    description: 'A valid approval for a write, used to discharge a read.',
    approval: { action: 'write' },
  });
  await variant({
    name: 'approval-expired-before-issuance',
    description: 'The approval expired before the receipt was issued.',
    approval: { approvedAt: '2026-06-01T10:00:00Z', expiresAt: '2026-06-01T10:30:00Z' },
  });
  await variant({
    name: 'approval-from-unlisted-reviewer',
    description: 'Correctly signed, but its reviewer is not among the verifier\'s authorized reviewers.',
    reviewers: [OTHER_REVIEWER],
  });
  await variant({
    name: 'approval-without-reviewer-list',
    description: 'Correctly signed, but the verifier names no authorized reviewers, so no approval can count.',
    reviewers: null,
  });
  await variant({
    name: 'approval-self-signed-by-actor',
    description: 'The actor signs the approval of their own emergency access.',
    signAs: 'actor',
    reviewers: [REVIEWER],
  });
}

const bundle = {
  schema: 'nexifuse.conformance/v1',
  generatedWith: 'deterministic-seeds',
  description: 'Golden attestation vectors with expected verdicts. Any verify() implementation must reproduce expect.ok and the named failing required-checks.',
  now: FIXED_NOW,
  didDocs: [...didDocs.values()],
  cases,
};

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.join(__dirname, '..', 'vectors');
fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, 'conformance.json');
fs.writeFileSync(outFile, JSON.stringify(bundle, null, 2) + '\n');

console.log(`Wrote ${cases.length} golden vectors -> ${path.relative(process.cwd(), outFile)}`);
for (const c of cases) console.log(`  ${c.expect.ok ? '✓ ok ' : '✗ deny'}  ${c.name}`);
