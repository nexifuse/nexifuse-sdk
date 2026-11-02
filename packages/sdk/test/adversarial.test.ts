/**
 * Adversarial suite (brief §9). Each test encodes an attack and asserts verify()
 * fails closed - or, where the attestation is a valid historical fact, that a
 * strict consumer can still reject a stale replay.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLocalDeployment,
  issue,
  verify,
  anchorBatch,
  NoopAnchorPublisher,
  type Attestation,
  type VerificationContext,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

async function validSetup(draw = 1423, scope = ['Observation']) {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nexifuse:patient/p', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nexifuse:agent/a', role: 'AGENT', kind: 'agent', seed: 'a' });
  dep.putRecord({ drawId: draw, recordType: 'laboratory', ciphertext: `ENC(${draw})` });
  const grant = await dep.issueGrant({ patient, grantee: agent.did, drawId: draw, scope, purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: draw, fhir: scope }, purpose: 'treatment', scope: { fhir: scope } });
  return { dep, patient, agent, grant, attestation };
}

function ctxOf(dep: Awaited<ReturnType<typeof validSetup>>['dep'], extra?: Partial<VerificationContext>): VerificationContext {
  return { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, now: new Date(AT), ...extra };
}

test('baseline valid attestation verifies', async () => {
  const s = await validSetup();
  const v = await verify(s.attestation, ctxOf(s.dep, { logSegment: await s.dep.log.all() }));
  assert.equal(v.ok, true, v.reasons.join('; '));
});

test('replay: a stale (expired) attestation is a valid fact but a strict consumer rejects it', async () => {
  const s = await validSetup();
  // verify "now" long after expiry (default ttl 1h)
  const later = new Date('2026-06-02T00:00:00Z');
  const v = await verify(s.attestation, ctxOf(s.dep, { now: later, logSegment: await s.dep.log.all() }));
  assert.equal(v.ok, true, 'historical validity holds');
  const active = v.checks.find((c) => c.name === 'currently-active');
  assert.equal(active?.ok, false, 'currently-active must be false when replayed past expiry');
});

test('scope escalation is rejected (live)', async () => {
  const s = await validSetup(1424, ['Observation']);
  const att: Attestation = JSON.parse(JSON.stringify(s.attestation));
  // can't just edit (sig), so mint a fresh over-broad claim via issue()
  const bad = await issue({
    type: 'access', actor: { did: s.agent.did, kind: 'agent', role: 'AGENT' }, subject: s.patient.did,
    resource: { drawId: 1424 }, action: 'read', purpose: 'treatment',
    consent: { grantRef: s.grant.grantRef, method: 'patient-key', verifiedAt: AT },
    scope: { fhir: ['Observation', 'Condition', 'MedicationRequest'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: AT }, signer: s.agent.signer, log: s.dep.log, clock,
  });
  void att;
  const v = await verify(bad, ctxOf(s.dep));
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'scope')?.ok, false);
});

test('revoked consent: future access fails, past attestation stays valid (monotonic)', async () => {
  const s = await validSetup(1425);
  // revoke AFTER issuance
  await s.dep.grants.revoke(s.grant.grantRef, '2026-06-01T13:00:00Z');
  const v = await verify(s.attestation, ctxOf(s.dep, { logSegment: await s.dep.log.all() }));
  assert.equal(v.ok, true, 'attestation issued before revocation remains valid');

  // a NEW access after revocation must be refused by the client
  const nxf = s.dep.clientFor(s.agent, { clock: () => new Date('2026-06-01T14:00:00Z') });
  await assert.rejects(
    () => nxf.access({ subject: s.patient.did, resource: { drawId: 1425, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } }),
    /consent/i,
  );
});

test('forged ledger anchor is rejected', async () => {
  const s = await validSetup(1426);
  const seg = await s.dep.log.all();
  const entry = seg.find((e) => e.attId === s.attestation.id)!;
  const res = await anchorBatch([entry], new NoopAnchorPublisher('local'));
  const att: Attestation = JSON.parse(JSON.stringify(s.attestation));
  const anchor = res.proofs.get(entry.entryHash)!;
  att.proof.anchor = { ...anchor, root: 'sha256:' + 'b'.repeat(64) };
  const v = await verify(att, ctxOf(s.dep, { logSegment: seg }));
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, false);
});

test('swapped actor (impersonation) fails signature', async () => {
  const s = await validSetup(1427);
  const att: Attestation = JSON.parse(JSON.stringify(s.attestation));
  att.actor.did = 'did:nexifuse:agent/impostor';
  const v = await verify(att, ctxOf(s.dep, { logSegment: await s.dep.log.all() }));
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'signature')?.ok, false);
});

test('prompt injection: agent cannot fabricate compliance it did not obtain', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nexifuse:patient/pi', role: 'PATIENT', kind: 'human', seed: 'pi' });
  const agent = dep.registerIdentity({ did: 'did:nexifuse:agent/pi', role: 'AGENT', kind: 'agent', seed: 'piA' });
  dep.putRecord({ drawId: 1700, recordType: 'laboratory', ciphertext: 'ENC(1700)' });
  // NO grant created. The "injected" agent mints a receipt anyway via raw issue().
  const att = await issue({
    type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: patient.did,
    resource: { drawId: 1700 }, action: 'read', purpose: 'treatment',
    consent: { grantRef: `draw:1700#${agent.did}`, method: 'patient-key', verifiedAt: AT },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: AT }, signer: agent.signer, log: dep.log, clock,
  });
  // The signature is real, but no grant backs the consent claim.
  const v = await verify(att, ctxOf(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'consent')?.ok, false);
  // And the safe client path would have refused before any access happened:
  const nxf = dep.clientFor(agent, { clock });
  await assert.rejects(
    () => nxf.access({ subject: patient.did, resource: { drawId: 1700, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } }),
    /consent/i,
  );
});

test('prompt injection: an empty subject does not skip consent', async () => {
  const dep = createLocalDeployment();
  dep.registerIdentity({ did: 'did:nexifuse:patient/es', role: 'PATIENT', kind: 'human', seed: 'es' });
  const agent = dep.registerIdentity({ did: 'did:nexifuse:agent/es', role: 'AGENT', kind: 'agent', seed: 'esA' });
  dep.putRecord({ drawId: 1750, recordType: 'laboratory', ciphertext: 'ENC(1750)' });
  const before = (await dep.log.all()).length;
  // An injected tool call names no subject: there is no grant to look up, so it must
  // fail, not pass as the agent reading "its own" record.
  const nxf = dep.clientFor(agent, { clock });
  await assert.rejects(
    () => nxf.access({ subject: '', resource: { drawId: 1750, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } }),
    /requires the data subject/,
  );
  assert.equal((await dep.log.all()).length, before, 'no receipt was minted');
});

test('clock-skew abuse: notBefore far in the future fails freshness', async () => {
  const s = await validSetup(1428);
  const bad = await issue({
    type: 'access', actor: { did: s.agent.did, kind: 'agent', role: 'AGENT' }, subject: s.patient.did,
    resource: { drawId: 1428 }, action: 'read', purpose: 'treatment',
    consent: { grantRef: s.grant.grantRef, method: 'patient-key', verifiedAt: AT },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    // notBefore one day AFTER issuedAt -> ordering violated beyond skew
    time: { issuedAt: AT, notBefore: '2026-06-02T12:00:03Z', expiresAt: '2026-06-02T13:00:03Z' },
    signer: s.agent.signer, log: s.dep.log, clock,
  });
  const v = await verify(bad, ctxOf(s.dep, { clockSkewSeconds: 60 }));
  assert.equal(v.checks.find((c) => c.name === 'freshness')?.ok, false);
});

test('break-glass requires the review obligation to be discharged', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nexifuse:patient/bg', role: 'PATIENT', kind: 'human', seed: 'bg' });
  const doctor = dep.registerIdentity({ did: 'did:nexifuse:user/doc', role: 'DOCTOR', kind: 'human', seed: 'doc' });
  dep.putRecord({ drawId: 1800, recordType: 'laboratory', ciphertext: 'ENC(1800)' });
  await dep.issueGrant({ patient, grantee: doctor.did, drawId: 1800, scope: ['Observation'], purpose: ['treatment'], method: 'break-glass' });
  const nxf = dep.clientFor(doctor, { clock, actor: { role: 'DOCTOR', kind: 'human' } });

  // Without signed approval evidence the client refuses (human-in-the-loop).
  // Caller-supplied obligation id strings are no longer accepted at issuance.
  await assert.rejects(
    () => nxf.access({ subject: patient.did, resource: { drawId: 1800, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } }),
    /human-in-the-loop|obligation|signed/i,
  );
  await assert.rejects(
    () => (nxf.access as any)({
      subject: patient.did, resource: { drawId: 1800, fhir: ['Observation'] }, purpose: 'treatment',
      scope: { fhir: ['Observation'] }, approvals: ['obl.breakglass-review'],
    }),
    /human-in-the-loop|obligation|signed/i,
  );
});

test('unsigned grant rejected by default, accepted only when explicitly allowed', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nexifuse:patient/u', role: 'PATIENT', kind: 'human', seed: 'u' });
  const agent = dep.registerIdentity({ did: 'did:nexifuse:agent/u', role: 'AGENT', kind: 'agent', seed: 'uA' });
  dep.putRecord({ drawId: 1900, recordType: 'laboratory', ciphertext: 'ENC(1900)' });
  const grant = await dep.issueGrant({ patient, grantee: agent.did, drawId: 1900, scope: ['Observation'], purpose: ['treatment'] });
  const { proof: _p, ...unsigned } = grant;
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 1900, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });

  const strict = await verify(attestation, { didResolver: dep.resolver, grant: unsigned, now: new Date(AT) });
  assert.equal(strict.ok, false);
  const lenient = await verify(attestation, { didResolver: dep.resolver, grant: unsigned, now: new Date(AT), allowUnsignedGrants: true });
  assert.equal(lenient.ok, true, lenient.reasons.join('; '));
});
