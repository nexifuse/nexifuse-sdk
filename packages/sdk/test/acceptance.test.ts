/**
 * End-to-end verification guarantees. Each test targets one guarantee and fails
 * INDEPENDENTLY, so a single bug cannot make several pass for the wrong reason:
 *
 *   - a correctly signed but policy-denied receipt fails verification
 *   - a valid Merkle proof without confirmed anchor state fails strict mode
 *   - break-glass cannot satisfy review obligations without signed reviewer evidence
 *   - human-approval cannot satisfy review obligations without signed reviewer evidence
 *     (self-mutations are the exception: the subject's own signature discharges it)
 *   - a historical receipt verifies against the consent version active at issuance
 *   - an unknown/untrusted DID cannot authenticate an actor
 *
 * Two related guarantees are checked elsewhere: public routes cannot accept
 * caller-selected identities (caller-identity.test.ts), and a third party can
 * independently reproduce the anchored evidence bundle — offline via
 * evidence.test.ts / `npm run verify:evidence`, and on Midnight mainnet via
 * `npm run verify:evidence:midnight` (receipt root → published tx + Compact source).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLocalDeployment,
  verify,
  issue,
  anchorBatch,
  NoopAnchorPublisher,
  signApproval,
  grantRefFor,
  InMemoryDidResolver,
  type Attestation,
  type VerificationContext,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

function ctx(dep: ReturnType<typeof createLocalDeployment>, extra?: Partial<VerificationContext>): VerificationContext {
  return {
    didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, now: new Date(AT),
    // the reviewers used below; the self-approval test signs as the actor, which is refused first
    authorizedReviewers: new Set(['did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165', 'did:nxid:7d6576f0-abd1-566d-ac7f-e82865932cac']),
    ...extra,
  };
}

// ── signed but policy-denied ────────────────────────────────────────────
test('a correctly signed receipt whose policy would DENY fails verification', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human', seed: 'p1' });
  const doctor = dep.registerIdentity({ did: 'did:nxid:801c06d4-bf86-5ae9-a002-3f4f0dce0514', role: 'DOCTOR', kind: 'human', seed: 'd1' });
  const drawId = 2001;
  // A real, patient-signed grant that authorizes purpose "payment" - so CONSENT passes.
  await dep.issueGrant({ patient, grantee: doctor.did, drawId, scope: ['Observation'], purpose: ['payment'] });

  // DEFAULT_POLICY has no rule permitting a DOCTOR read for purpose "payment" -> deny.
  // The receipt nonetheless CLAIMS decision: permit and is validly signed by the doctor.
  const att = await issue({
    type: 'access',
    actor: { did: doctor.did, kind: 'human', role: 'DOCTOR' },
    subject: patient.did,
    resource: { drawId, fhir: ['Observation'] },
    action: 'read',
    purpose: 'payment',
    consent: { grantRef: grantRefFor(drawId, doctor.did), method: 'delegated', verifiedAt: AT },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] }, // FALSE claim
    time: { issuedAt: AT },
    signer: doctor.signer,
    log: dep.log,
    clock,
  });

  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.checks.find((c) => c.name === 'signature')?.ok, true, 'signature is genuinely valid');
  assert.equal(v.checks.find((c) => c.name === 'policy')?.ok, false, 'policy re-evaluation must deny');
  assert.equal(v.ok, false);
});

// ── valid Merkle inclusion, no confirmed anchor, strict mode ─────────────
test('a valid Merkle proof without a confirmed anchor fails strict verification', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:5d1b7877-706a-5f46-b615-430104be12da', role: 'PATIENT', kind: 'human', seed: 'p2' });
  const agent = dep.registerIdentity({ did: 'did:nxid:c5b784a8-1cc0-540f-b705-70e61f54b1ba', role: 'AGENT', kind: 'agent', seed: 'a2' });
  dep.putRecord({ drawId: 2002, recordType: 'laboratory', ciphertext: 'ENC(2002)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 2002, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 2002, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });

  // Attach a STRUCTURALLY VALID anchor (real Merkle inclusion) but provide NO verifier.
  const seg = await dep.log.all();
  const entry = seg.find((e) => e.attId === attestation.id)!;
  const res = await anchorBatch([entry], new NoopAnchorPublisher('local'));
  const att: Attestation = JSON.parse(JSON.stringify(attestation));
  att.proof.anchor = res.proofs.get(entry.entryHash)!;

  const v = await verify(att, ctx(dep, { logSegment: seg, requireAnchor: true }));
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, true, 'inclusion is genuinely valid');
  assert.equal(v.checks.find((c) => c.name === 'anchor-notarization')?.ok, false, 'no external confirmation -> fails');
  assert.equal(v.ok, false, 'strict anchoring is not satisfied by inclusion alone');
});

// ── break-glass needs SIGNED reviewer evidence ──────────────────────────
async function breakGlassReceipt(dep: ReturnType<typeof createLocalDeployment>, opts: {
  patient: string; actor: { did: string; signer: any }; approvals?: any[];
}) {
  return issue({
    type: 'access',
    actor: { did: opts.actor.did, kind: 'human', role: 'DOCTOR' },
    subject: opts.patient,
    resource: { drawId: 2004 },
    action: 'read',
    purpose: 'treatment',
    consent: { grantRef: `draw:2004#${opts.actor.did}`, method: 'break-glass', verifiedAt: AT },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    // DEFAULT_POLICY attaches BOTH obligations for a break-glass clinical read; the
    // receipt must carry the full set (policy re-evaluation compares it exactly).
    policy: {
      id: 'pol.default', version: '3', decision: 'permit',
      obligations: [
        { id: 'obl.breakglass-review', fulfilled: true },
        { id: 'obl.min-necessary', fulfilled: true },
      ],
    },
    ...(opts.approvals ? { approvals: opts.approvals } : {}),
    time: { issuedAt: AT },
    signer: opts.actor.signer,
    log: dep.log,
    clock,
  });
}

test('break-glass with a fulfilled FLAG but no signed evidence fails', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:4d5d093d-19cd-5dad-88de-25ccc2089a3f', role: 'PATIENT', kind: 'human', seed: 'p4' });
  const er = dep.registerIdentity({ did: 'did:nxid:9ef0088c-37e1-5a8b-908f-b647a327a71d', role: 'DOCTOR', kind: 'human', seed: 'er' });
  const att = await breakGlassReceipt(dep, { patient: patient.did, actor: er });
  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, false, 'a fulfilled flag is not an approval');
  assert.equal(v.checks.find((c) => c.name === 'consent')?.ok, false);
});

test('break-glass with valid reviewer-signed evidence verifies', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:c7e72788-9db5-52d2-b6c9-395ddba005c0', role: 'PATIENT', kind: 'human', seed: 'p4b' });
  const er = dep.registerIdentity({ did: 'did:nxid:56797764-af24-5927-b10b-9a1c7b0b3a5b', role: 'DOCTOR', kind: 'human', seed: 'erb' });
  const reviewer = dep.registerIdentity({ did: 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165', role: 'DOCTOR', kind: 'human', seed: 'rev' });
  const approval = await signApproval(
    { obligationId: 'obl.breakglass-review', reviewer: reviewer.did, subject: patient.did, action: 'read', drawId: 2004,
      evidenceRef: 'ticket:1', approvedAt: AT, expiresAt: '2026-06-01T12:30:03Z', nonce: 'n1' },
    reviewer.signer,
  );
  const att = await breakGlassReceipt(dep, { patient: patient.did, actor: er, approvals: [approval] });
  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, true, v.reasons.join('; '));
});

test('a reviewer cannot approve their OWN break-glass access (self-approval)', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:a1848f49-3ffc-5f49-bb4a-90237037ab4d', role: 'PATIENT', kind: 'human', seed: 'p4c' });
  const er = dep.registerIdentity({ did: 'did:nxid:2dc39155-938a-541f-acdb-475d8b4914cb', role: 'DOCTOR', kind: 'human', seed: 'erc' });
  // The actor signs their own approval -> must be rejected.
  const approval = await signApproval(
    { obligationId: 'obl.breakglass-review', reviewer: er.did, subject: patient.did, action: 'read', drawId: 2004,
      evidenceRef: 'ticket:2', approvedAt: AT, expiresAt: '2026-06-01T12:30:03Z', nonce: 'n2' },
    er.signer,
  );
  const att = await breakGlassReceipt(dep, { patient: patient.did, actor: er, approvals: [approval] });
  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, false, 'self-approval is not valid reviewer evidence');
});

// ── human-approval needs SIGNED reviewer evidence (same bar as break-glass) ──
async function humanApprovalWrite(dep: ReturnType<typeof createLocalDeployment>, opts: {
  patient: string; actor: { did: string; signer: any }; approvals?: any[];
}) {
  return issue({
    type: 'action',
    actor: { did: opts.actor.did, kind: 'human', role: 'DOCTOR' },
    subject: opts.patient,
    resource: { drawId: 2010 },
    action: 'write',
    purpose: 'treatment',
    consent: { grantRef: `draw:2010#${opts.actor.did}`, method: 'patient-key', verifiedAt: AT },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: {
      id: 'pol.default', version: '3', decision: 'permit',
      obligations: [{ id: 'obl.human-approval', fulfilled: true }],
    },
    ...(opts.approvals ? { approvals: opts.approvals } : {}),
    time: { issuedAt: AT },
    signer: opts.actor.signer,
    log: dep.log,
    clock,
  });
}

test('human-approval with a fulfilled FLAG but no signed evidence fails', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:271faee9-5b7b-5556-9e00-eeb8ff246001', role: 'PATIENT', kind: 'human', seed: 'ha1' });
  const doctor = dep.registerIdentity({ did: 'did:nxid:bb6de455-7c34-5ebf-8399-8b1adbd5a81e', role: 'DOCTOR', kind: 'human', seed: 'ha1d' });
  // Third-party write: actor ≠ subject, so self-mutation discharge does not apply.
  const att = await humanApprovalWrite(dep, { patient: patient.did, actor: doctor });
  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, false, 'a fulfilled flag is not an approval for obl.human-approval');
  assert.match(v.reasons.join('; '), /human-approval|reviewer-signed|approval/i);
});

test('human-approval with valid reviewer-signed evidence verifies', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:101cf1cd-d646-5188-b1c5-09f3687464da', role: 'PATIENT', kind: 'human', seed: 'ha2' });
  const doctor = dep.registerIdentity({ did: 'did:nxid:e9bc670a-e6ab-57db-a879-66c06cc32702', role: 'DOCTOR', kind: 'human', seed: 'ha2d' });
  const reviewer = dep.registerIdentity({ did: 'did:nxid:7d6576f0-abd1-566d-ac7f-e82865932cac', role: 'DOCTOR', kind: 'human', seed: 'ha2r' });
  await dep.issueGrant({ patient, grantee: doctor.did, drawId: 2010, scope: ['Observation'], purpose: ['treatment'] });
  const approval = await signApproval(
    { obligationId: 'obl.human-approval', reviewer: reviewer.did, subject: patient.did, action: 'write', drawId: 2010,
      evidenceRef: 'ticket:HA-1', approvedAt: AT, expiresAt: '2026-06-01T12:30:03Z', nonce: 'ha-n1' },
    reviewer.signer,
  );
  const att = await humanApprovalWrite(dep, { patient: patient.did, actor: doctor, approvals: [approval] });
  // Consent for a third-party write still needs a grant; pass it explicitly.
  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all(), grant: (await dep.grants.get(grantRefFor(2010, doctor.did)))! }));
  assert.equal(v.ok, true, v.reasons.join('; '));
});

test('self-mutation human-approval is discharged by the subject signature (no separate reviewer)', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:ce279270-b54e-536a-8bde-8e00968f2343', role: 'PATIENT', kind: 'human', seed: 'ha3' });
  // Patient writes their own record: actor == subject. The receipt signature is the approval.
  const att = await issue({
    type: 'action',
    actor: { did: patient.did, kind: 'human', role: 'PATIENT' },
    subject: patient.did,
    resource: { drawId: 2011 },
    action: 'write',
    purpose: 'treatment',
    consent: { grantRef: `draw:2011#${patient.did}`, method: 'patient-key', verifiedAt: AT },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: {
      id: 'pol.default', version: '3', decision: 'permit',
      obligations: [{ id: 'obl.human-approval', fulfilled: true }],
    },
    time: { issuedAt: AT },
    signer: patient.signer,
    log: dep.log,
    clock,
  });
  const v = await verify(att, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, true, v.reasons.join('; '));
});

// ── historical receipt binds the consent version active at issuance ──────
test('a re-grant does not retroactively change a historical receipt', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:cc2016cc-5c2e-5c8c-ae7e-8a28830add53', role: 'PATIENT', kind: 'human', seed: 'p5' });
  const agent = dep.registerIdentity({ did: 'did:nxid:6b18049d-7d2b-55a4-9624-c62c65bbf6a6', role: 'AGENT', kind: 'agent', seed: 'a5' });
  dep.putRecord({ drawId: 2005, recordType: 'laboratory', ciphertext: 'ENC(2005)' });

  // v1: broad grant (Observation + Condition), issued before the receipt.
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 2005, scope: ['Observation', 'Condition'], purpose: ['treatment'], issuedAt: '2026-06-01T11:00:00Z' });

  // Receipt issued at AT, exercising the "Condition" scope that v1 allows.
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 2005, fhir: ['Condition'] }, purpose: 'treatment', scope: { fhir: ['Condition'] } });
  assert.equal((await verify(attestation, ctx(dep, { logSegment: await dep.log.all() }))).ok, true, 'valid when issued');

  // v2: patient narrows the grant AFTER the fact, dropping "Condition".
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 2005, scope: ['Observation'], purpose: ['treatment'], issuedAt: '2026-06-01T13:00:00Z' });

  // The historical receipt must STILL verify against v1 (the version active at issuance),
  // not the narrowed v2 - otherwise a later re-grant rewrites the past.
  const v = await verify(attestation, ctx(dep, { logSegment: await dep.log.all() }));
  assert.equal(v.ok, true, `historical receipt must bind v1; reasons: ${v.reasons.join('; ')}`);
  assert.equal(v.checks.find((c) => c.name === 'consent')?.ok, true);
  assert.equal(v.checks.find((c) => c.name === 'scope')?.ok, true);

  // Sanity: the CURRENT materialized grant really is the narrowed v2.
  const current = await dep.grants.get(grantRefFor(2005, agent.did));
  assert.deepEqual(current?.scope.fhir, ['Observation'], 'latest version dropped Condition');
});

// ── (+) an unknown/untrusted DID cannot authenticate an actor ────────────────
test('untrusted DID: a receipt whose actor key is not in the trusted resolver fails', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:96b99d47-c01c-5deb-af87-0c0297e68938', role: 'PATIENT', kind: 'human', seed: 'p6' });
  const agent = dep.registerIdentity({ did: 'did:nxid:6aa5dce1-b87d-51a4-9e5d-ac563b52144a', role: 'AGENT', kind: 'agent', seed: 'a6' });
  dep.putRecord({ drawId: 2006, recordType: 'laboratory', ciphertext: 'ENC(2006)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 2006, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 2006, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });

  // Verify with a FRESH resolver that has never seen the actor's key: authentication fails.
  const emptyResolver = new InMemoryDidResolver();
  const v = await verify(attestation, { ...ctx(dep, { logSegment: await dep.log.all() }), didResolver: emptyResolver });
  assert.equal(v.checks.find((c) => c.name === 'signature')?.ok, false, 'unresolvable actor key must fail');
  assert.equal(v.ok, false);
});
