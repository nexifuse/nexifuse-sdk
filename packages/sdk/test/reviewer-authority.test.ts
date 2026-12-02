/**
 * Issue #2 / threat model T-27: a human-review obligation is discharged only by a human
 * reviewer the deployment authorizes. A valid signature from any other DID - another AI
 * agent above all - is refused, at issuance and by verify().
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createLocalDeployment, signApproval, verify, type LocalDeployment, type RegisteredIdentity } from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

function world() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:271faee9-5b7b-5556-9e00-eeb8ff246001', role: 'PATIENT', kind: 'human', seed: 'ra-p' });
  const agentA = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'ra-a' });
  const agentB = dep.registerIdentity({ did: 'did:nxid:96148992-a643-5b61-b0d1-32a27a8b06b9', role: 'AGENT', kind: 'agent', seed: 'ra-b' });
  const human = dep.registerIdentity({ did: 'did:nxid:7d6576f0-abd1-566d-ac7f-e82865932cac', role: 'DOCTOR', kind: 'human', seed: 'ra-h' });
  const outsider = dep.registerIdentity({ did: 'did:nxid:e3ef56bf-aaa4-57ab-a561-5216351b9f2a', role: 'DOCTOR', kind: 'human', seed: 'ra-o' });
  dep.putRecord({ drawId: 9, recordType: 'laboratory', ciphertext: 'ENC(9)' });
  return { dep, patient, agentA, agentB, human, outsider };
}

/** agentA records a write on the patient's draw 9 - a high-risk action needing human approval. */
async function write(dep: LocalDeployment, patient: RegisteredIdentity, agentA: RegisteredIdentity, reviewer: RegisteredIdentity, nonce: string) {
  await dep.issueGrant({ patient, grantee: agentA.did, drawId: 9, scope: ['Observation'], purpose: ['treatment'] });
  const approval = await signApproval({
    obligationId: 'obl.human-approval', reviewer: reviewer.did, subject: patient.did, action: 'write', drawId: 9,
    evidenceRef: 'ticket:RA-1', approvedAt: AT, expiresAt: '2026-06-01T12:30:03Z', nonce,
  }, reviewer.signer);
  return dep.clientFor(agentA, { clock }).attest({
    action: 'write', subject: patient.did, resource: { drawId: 9 }, purpose: 'treatment',
    inputsHash: 'sha256:' + 'a'.repeat(64), scope: { fhir: ['Observation'] }, signedApprovals: [approval],
  });
}

test('a listed human reviewer can approve, and the receipt verifies', async () => {
  const { dep, patient, agentA, human } = world();
  dep.authorizedReviewers.add(human.did);
  const att = await write(dep, patient, agentA, human, 'ra-1');
  const v = await verify(att, {
    didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all(),
    authorizedReviewers: dep.reviewerAuthority, now: clock(),
  });
  assert.equal(v.ok, true, v.reasons.join('; '));
});

test('two agents cannot cross-approve: agent B approving agent A is refused', async () => {
  const { dep, patient, agentA, agentB } = world();
  await assert.rejects(() => write(dep, patient, agentA, agentB, 'ra-2'), /not an authorized approver/);
});

test('an agent stays refused even when someone lists it as a reviewer', async () => {
  const { dep, patient, agentA, agentB } = world();
  dep.authorizedReviewers.add(agentB.did);
  await assert.rejects(() => write(dep, patient, agentA, agentB, 'ra-3'), /not an authorized approver/);
});

test('a human who is not listed is refused', async () => {
  const { dep, patient, agentA, human, outsider } = world();
  dep.authorizedReviewers.add(human.did);
  await assert.rejects(() => write(dep, patient, agentA, outsider, 'ra-4'), /not an authorized approver/);
});

test('with no reviewers listed, every approval is refused', async () => {
  const { dep, patient, agentA, human } = world();
  await assert.rejects(() => write(dep, patient, agentA, human, 'ra-5'), /not an authorized approver/);
});

test('verify() refuses a receipt whose approval came from an agent, and with no reviewer list', async () => {
  const { dep, patient, agentA, human, agentB } = world();
  dep.authorizedReviewers.add(human.did);
  const att = await write(dep, patient, agentA, human, 'ra-6');
  const ctx = { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all(), now: clock() };
  const none = await verify(att, ctx);
  assert.equal(none.ok, false);
  assert.match(none.reasons.join('; '), /no authorized reviewers configured/);
  const onlyAgent = await verify(att, { ...ctx, authorizedReviewers: new Set([agentB.did]) });
  assert.match(onlyAgent.reasons.join('; '), /not an authorized approver/);
});
