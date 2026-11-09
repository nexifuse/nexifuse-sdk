/**
 * Property tests (brief §9): verify(issue(valid)) == permit for many valid inputs;
 * verify is monotonic under revocation; the local log is tamper-evident.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLocalDeployment,
  verify,
  MemoryLogStore,
  type VerificationContext,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

const SCOPES = [['Observation'], ['Observation', 'Condition'], ['DiagnosticReport'], ['Procedure', 'Encounter']];
const PURPOSES = ['treatment', 'operations', 'research', 'patient-access'] as const;
/** A distinct, deterministic did:nxid per number. */
const nxid = (n: number) => `did:nxid:00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

test('verify(issue(x)) == permit for all valid x', async () => {
  let n = 0;
  for (let i = 0; i < SCOPES.length; i++) {
    for (const purpose of PURPOSES) {
      const draw = 2000 + i * 10 + PURPOSES.indexOf(purpose);
      const dep = createLocalDeployment();
      const patient = dep.registerIdentity({ did: nxid(draw), role: 'PATIENT', kind: 'human', seed: `p${draw}` });
      const agent = dep.registerIdentity({ did: nxid(draw + 1_000_000), role: 'AGENT', kind: 'agent', seed: `a${draw}` });
      dep.putRecord({ drawId: draw, recordType: 'laboratory', ciphertext: `ENC(${draw})` });
      await dep.issueGrant({ patient, grantee: agent.did, drawId: draw, scope: SCOPES[i]!, purpose: [purpose] });
      const nxf = dep.clientFor(agent, { clock });
      const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: draw, fhir: SCOPES[i]! }, purpose, scope: { fhir: SCOPES[i]! } });
      const ctx: VerificationContext = { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all(), now: new Date(AT) };
      const v = await verify(attestation, ctx);
      assert.equal(v.ok, true, `draw ${draw} purpose ${purpose}: ${v.reasons.join('; ')}`);
      n++;
    }
  }
  assert.ok(n >= 16, `exercised ${n} valid configurations`);
});

test('monotonic under revocation: revoking later never un-validates an earlier attestation', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:a528bc21-cbde-53ef-9c5d-49ee2aed7bd9', role: 'PATIENT', kind: 'human', seed: 'm' });
  const agent = dep.registerIdentity({ did: 'did:nxid:b33cdd03-60e4-513d-8b8f-0a987984db1f', role: 'AGENT', kind: 'agent', seed: 'mA' });
  dep.putRecord({ drawId: 2500, recordType: 'laboratory', ciphertext: 'ENC(2500)' });
  const grant = await dep.issueGrant({ patient, grantee: agent.did, drawId: 2500, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 2500, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });

  const ctxBefore: VerificationContext = { didResolver: dep.resolver, grants: dep.grants, logSegment: await dep.log.all(), now: new Date(AT) };
  assert.equal((await verify(attestation, ctxBefore)).ok, true);

  // revoke strictly after issuance
  await dep.grants.revoke(grant.grantRef, '2026-06-01T13:00:00Z');
  const ctxAfter: VerificationContext = { didResolver: dep.resolver, grants: dep.grants, logSegment: await dep.log.all(), now: new Date(AT) };
  assert.equal((await verify(attestation, ctxAfter)).ok, true, 'still valid after later revocation');

  // history is preserved (revoke-with-history)
  const history = await dep.grants.history(grant.grantRef);
  assert.equal(history.filter((e) => e.kind === 'grant').length, 1);
  assert.equal(history.filter((e) => e.kind === 'revoke').length, 1);
});

test('local hash-chained log detects tampering (no chain required)', async () => {
  const log = new MemoryLogStore('hub-t');
  await log.append({ attId: 'att_1', coreHash: 'sha256:' + '1'.repeat(64), actorSig: 'sigA' });
  await log.append({ attId: 'att_2', coreHash: 'sha256:' + '2'.repeat(64), actorSig: 'sigB' });
  await log.append({ attId: 'att_3', coreHash: 'sha256:' + '3'.repeat(64), actorSig: 'sigC' });
  assert.equal((await log.verify()).ok, true);

  // Tamper with a middle entry's content and re-check the chain.
  const all = await log.all();
  const tampered = all.map((e) => ({ ...e }));
  tampered[1]!.coreHash = 'sha256:' + '9'.repeat(64);
  const { verifyChain } = await import('../src/log/hashchain.js');
  const res = verifyChain(tampered);
  assert.equal(res.ok, false);
  assert.equal(res.brokenAt, 1);
});
