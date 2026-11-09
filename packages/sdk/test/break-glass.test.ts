/**
 * Break-glass (standing emergency key). Every sealed record also gets an envelope for
 * the configured emergency identity, so a clinician can reach a record when the patient
 * cannot consent. The controls: policy must permit it, a human approval must be
 * RECORDED, the actor still needs the envelope, and the receipt is permanently marked
 * break-glass and only verifies once the review is discharged.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SecureRecordService,
  InMemoryDidResolver,
  InMemoryGrantStore,
  InMemoryPolicyRegistry,
  InMemoryEncryptionKeyResolver,
  MemoryLogStore,
  DEFAULT_POLICY,
  generateRsaRecipient,
  ed25519FromSeed,
  isRecipient,
  signApproval,
  type Actor,
  type Decryptor,
  type Signer,
  type SecureRecordDeps,
} from '../src/index.js';

const PHI = JSON.stringify({ bp: '150/95', note: 'EMERGENCY PATIENT' });
const AT = '2026-06-01T12:00:03Z';
const BREAK_GLASS_DID = 'did:nxid:6fecb462-fe7e-5e57-b1cd-ab5f12e81914';
const REVIEWER_DID = 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165';

/** build a reviewer-signed approval discharging the break-glass review obligation. */
async function bgApproval(signers: Map<string, Signer>, subject: string) {
  return signApproval(
    { obligationId: 'obl.breakglass-review', reviewer: REVIEWER_DID, subject,
      evidenceRef: 'ticket:ER-jane', approvedAt: AT, nonce: 'bg-jane-1' },
    signers.get(REVIEWER_DID)!,
  );
}

function setup(onBreakGlass?: SecureRecordDeps['onBreakGlass']) {
  const resolver = new InMemoryDidResolver();
  const grants = new InMemoryGrantStore();
  const policies = new InMemoryPolicyRegistry([DEFAULT_POLICY]);
  const encKeys = new InMemoryEncryptionKeyResolver();
  const log = new MemoryLogStore('hub-bg');
  const signers = new Map<string, Signer>();
  const decryptors = new Map<string, Decryptor>();

  const reg = (did: string, seed: string) => {
    const kid = `${did}#key-1`;
    const { signer, publicKey } = ed25519FromSeed(crypto.createHash('sha256').update(seed).digest(), kid);
    resolver.registerKey(did, kid, publicKey, 'EdDSA');
    signers.set(did, signer);
    const g = generateRsaRecipient(did);
    encKeys.register(g.recipient);
    decryptors.set(did, g.decryptor);
  };
  reg('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff', 'jane');
  reg('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668', 'doc');
  reg(BREAK_GLASS_DID, 'emergency');
  reg(REVIEWER_DID, 'reviewer'); // an authorized human reviewer, distinct from the actor

  let tick = 0;
  const svc = new SecureRecordService({
    encKeys, grants, log, resolver, policies,
    signerFor: (d) => signers.get(d)!,
    clock: () => new Date(Date.parse(AT) + tick++ * 60_000),
    breakGlassDid: BREAK_GLASS_DID,
    ...(onBreakGlass ? { onBreakGlass } : {}),
  });
  return { svc, decryptors, signers };
}

const patient: Actor = { did: 'did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff', kind: 'human', role: 'PATIENT' };
const doctor: Actor = { did: 'did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668', kind: 'human', role: 'DOCTOR' };
// the emergency identity is a clinical role, so DEFAULT_POLICY's break-glass rule applies
const emergency: Actor = { did: BREAK_GLASS_DID, kind: 'human', role: 'DOCTOR' };
const DRAW = 77;

test('every sealed record carries a standing emergency envelope', async () => {
  const { svc } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  assert.equal(isRecipient(sealed, patient.did), true, 'owner can open');
  assert.equal(isRecipient(sealed, BREAK_GLASS_DID), true, 'emergency identity can open');
  assert.equal(isRecipient(sealed, doctor.did), false, 'an ordinary doctor cannot');
});

test('emergency read is refused without a recorded human approval', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  // no approvals passed: the human-in-the-loop obligation is undischarged
  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: patient.did, actor: emergency,
      actorDecryptor: decryptors.get(BREAK_GLASS_DID)!, purpose: 'treatment', scope: ['Observation'],
      breakGlass: true,
    }),
    /human-in-the-loop|obligation/i,
  );
});

test('emergency read works with the review recorded, and the receipt verifies', async () => {
  const { svc, decryptors, signers } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  const { plaintext, attestation } = await svc.read({
    sealed, drawId: DRAW, subject: patient.did, actor: emergency,
    actorDecryptor: decryptors.get(BREAK_GLASS_DID)!, purpose: 'treatment', scope: ['Observation'],
    breakGlass: true,
    signedApprovals: [await bgApproval(signers, patient.did)],
  });
  assert.equal(plaintext.toString('utf8'), PHI, 'emergency access recovers the record');
  assert.equal(attestation.consent.method, 'break-glass', 'permanently marked as break-glass');
  assert.equal(JSON.stringify(attestation).includes('EMERGENCY PATIENT'), false, 'no PHI in the receipt');
  assert.ok(attestation.approvals?.length, 'signed approval evidence is bound into the receipt');
  const v = await svc.verify(attestation);
  assert.equal(v.ok, true, v.reasons.join('; '));
  const consent = v.checks.find((c) => c.name === 'consent');
  assert.match(consent?.reason ?? '', /break-glass/);
});

test('a refused emergency read never decrypts the record (policy gates decryption)', async () => {
  // Regression: the human-approval check must run BEFORE open(). Otherwise a refused
  // break-glass read still decrypts in memory and only then throws.
  const alerts: string[] = [];
  const { svc, decryptors, signers } = setup((e) => { alerts.push(e.actorDid); });
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });

  await assert.rejects(() => svc.read({
    sealed, drawId: DRAW, subject: patient.did, actor: emergency,
    actorDecryptor: decryptors.get(BREAK_GLASS_DID)!, purpose: 'treatment', scope: ['Observation'],
    breakGlass: true, // no signed approvals
  }));
  assert.equal(alerts.length, 0, 'refused attempt must not reach decryption (no alert, no plaintext)');

  // and the approved one does decrypt, and alerts exactly once
  await svc.read({
    sealed, drawId: DRAW, subject: patient.did, actor: emergency,
    actorDecryptor: decryptors.get(BREAK_GLASS_DID)!, purpose: 'treatment', scope: ['Observation'],
    breakGlass: true,
    signedApprovals: [await bgApproval(signers, patient.did)],
  });
  assert.equal(alerts.length, 1, 'exactly one alert, for the access that actually happened');
});

test('break-glass is restricted to the configured emergency identity', async () => {
  const { svc, decryptors, signers } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  const approval = await bgApproval(signers, patient.did);
  // an ordinary doctor cannot invoke break-glass to bypass consent
  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: patient.did, actor: doctor,
      actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'],
      breakGlass: true,
      signedApprovals: [approval],
    }),
    /break-glass is restricted/,
  );
});

test('caller-supplied obligation id strings are not accepted (signed evidence required)', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  // string obligation ids used to discharge the gate; they must not work anymore
  await assert.rejects(
    () => (svc.read as any)({
      sealed, drawId: DRAW, subject: patient.did, actor: emergency,
      actorDecryptor: decryptors.get(BREAK_GLASS_DID)!, purpose: 'treatment', scope: ['Observation'],
      breakGlass: true, approvals: ['obl.breakglass-review'],
    }),
    /human-in-the-loop|obligation|signed/i,
  );
});

test('normal (non-emergency) access still requires a real consent grant', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: patient.did, actor: doctor,
      actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'],
    }),
    /no consent grant/,
  );
});
