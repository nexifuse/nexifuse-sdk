/**
 * One test per verify() check, each isolating that check.
 *
 * Mutation testing showed these checks could be deleted without any test failing: other
 * checks happened to reject the same inputs (e.g. a changed actor also breaks the
 * signature payload). Here every receipt is re-signed and given a fresh log entry after
 * the edit, so signature and log inclusion pass and ONLY the check under test can fail.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  verify,
  toCore,
  canonicalBytes,
  hashRefOf,
  makeEntry,
  signGrant,
  signApproval,
  generateEd25519Signer,
  createLocalDeployment,
  InMemoryDidResolver,
  GENESIS_PREV,
  type Attestation,
  type Grant,
  type LogEntry,
  type Signer,
  type Verdict,
  type VerificationContext,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);
/** An edit that changes nothing. */
const unchanged = (a: Attestation) => a;
/** A copy of a grant without its signature, with some fields changed. */
function unsignedWith(g: Grant, over: Partial<Grant>): Grant {
  const { proof: _proof, ...rest } = g;
  return { ...rest, ...over };
}

async function world() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const other = dep.registerIdentity({ did: 'did:nxid:b7226191-a766-525a-b26c-305f8cf6ae52', role: 'PATIENT', kind: 'human', seed: 'q' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  const agentB = dep.registerIdentity({ did: 'did:nxid:96148992-a643-5b61-b0d1-32a27a8b06b9', role: 'AGENT', kind: 'agent', seed: 'b' });
  const doctor = dep.registerIdentity({ did: 'did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668', role: 'DOCTOR', kind: 'human', seed: 'doc' });
  const reviewer = dep.registerIdentity({ did: 'did:nxid:e3ef56bf-aaa4-57ab-a561-5216351b9f2a', role: 'DOCTOR', kind: 'human', seed: 'rev' });
  dep.putRecord({ drawId: 1, recordType: 'laboratory', ciphertext: 'ENC(1)' });
  const grant = await dep.issueGrant({ patient, grantee: agent.did, drawId: 1, scope: ['Observation'], purpose: ['treatment'] });
  const { attestation } = await dep.clientFor(agent, { clock }).access({
    subject: patient.did,
    resource: { drawId: 1, recordType: 'laboratory', fhir: ['Observation'] },
    purpose: 'treatment',
    scope: { fhir: ['Observation'] },
  });
  const ctx = (extra: Partial<VerificationContext> = {}): VerificationContext => ({
    didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, now: clock(),
    authorizedReviewers: new Set([reviewer.did]), ...extra,
  });
  return { dep, patient, other, agent, agentB, doctor, reviewer, grant, att: attestation, ctx };
}

/** Edit a receipt, then re-sign it with `signer` and give it a fresh one-entry log. */
async function reissue(base: Attestation, signer: Signer, edit: (a: Attestation) => unknown = unchanged) {
  const att = structuredClone(base);
  edit(att);
  const core = toCore(att);
  const actorSig = await signer.signPayload(canonicalBytes(core));
  const entry = makeEntry({ logId: 'reissued', seq: 0, prevHash: GENESIS_PREV, attId: att.id, coreHash: hashRefOf(core), actorSig });
  att.proof = { actorSig, log: { logId: 'reissued', seq: 0, prevHash: GENESIS_PREV, entryHash: entry.entryHash } };
  return { att, logSegment: [entry] as LogEntry[] };
}

const check = (v: Verdict, name: string) => v.checks.find((c) => c.name === name);
function failsOnly(v: Verdict, name: string, reason: RegExp) {
  const c = check(v, name);
  assert.ok(c, `no ${name} check`);
  assert.equal(c.ok, false, `${name} should fail`);
  assert.match(c.reason ?? '', reason);
  assert.equal(v.ok, false);
}

// --- baseline: the re-issue helper keeps a receipt valid -----------------------------

test('baseline: a re-issued, unmodified receipt verifies, with the full check list and no reasons', async () => {
  const w = await world();
  const { att, logSegment } = await reissue(w.att, w.agent.signer);
  const v = await verify(att, w.ctx({ logSegment }));
  assert.equal(v.ok, true, v.reasons.join('; '));
  assert.deepEqual(v.checks.map((c) => c.name), ['shape', 'signature', 'log-inclusion', 'anchor-notarization', 'consent', 'scope', 'freshness', 'currently-active', 'policy']);
  // passing checks may carry an explanation, but reasons lists only failures
  assert.ok(check(v, 'log-inclusion')!.reason);
  assert.deepEqual(v.reasons, []);
});

// --- 1. signature -----------------------------------------------------------------------

test('impersonation: a valid signature by another DID over a receipt naming this actor fails', async () => {
  const w = await world();
  const { att, logSegment } = await reissue(w.att, w.agentB.signer); // actor stays agent/a
  failsOnly(await verify(att, w.ctx({ logSegment })), 'signature', /signed by did:nxid:96148992-a643-5b61-b0d1-32a27a8b06b9, not actor did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816/);
});

test('an actor whose DID the resolver does not know fails the signature check', async () => {
  const w = await world();
  // (an unknown key id under a KNOWN DID falls back to that DID's key and fails as a mismatch)
  const { signer } = generateEd25519Signer('did:nxid:4711304e-8438-513c-9786-39306b93b9de#key-1');
  const { att, logSegment } = await reissue(w.att, signer, (a) => { a.actor = { did: 'did:nxid:4711304e-8438-513c-9786-39306b93b9de', kind: 'agent', role: 'AGENT' }; });
  failsOnly(await verify(att, w.ctx({ logSegment })), 'signature', /cannot resolve actor key did:nxid:4711304e-8438-513c-9786-39306b93b9de#key-1/);
});

test('a shape failure names the offending path', async () => {
  const w = await world();
  const bad = structuredClone(w.att) as unknown as Record<string, unknown>;
  bad.binding = { inputsHash: 'md5:x' };
  const v = await verify(bad as unknown as Attestation, w.ctx());
  assert.deepEqual(v.checks.map((c) => c.name), ['shape']);
  assert.match(v.checks[0]!.reason!, /^binding\.inputsHash: /);
});

// --- 2. log inclusion ---------------------------------------------------------------------

test('a receipt whose claimed seq holds a different entry in the log is not included', async () => {
  const w = await world();
  const { att } = await reissue(w.att, w.agent.signer);
  const other = await reissue(w.att, w.agent.signer, (a) => { a.id = 'att_01OTHERENTRY0000000000000'; });
  failsOnly(await verify(att, w.ctx({ logSegment: other.logSegment })), 'log-inclusion', /entry hash differs/);
});

test('a receipt whose seq is absent from the segment is not included', async () => {
  const w = await world();
  const { att } = await reissue(w.att, w.agent.signer);
  const moved = structuredClone(att);
  const body = { logId: 'reissued', seq: 5, prevHash: GENESIS_PREV, attId: moved.id, coreHash: hashRefOf(toCore(moved)), actorSig: moved.proof.actorSig };
  moved.proof.log = { logId: 'reissued', seq: 5, prevHash: GENESIS_PREV, entryHash: makeEntry(body).entryHash };
  const segment = (await reissue(w.att, w.agent.signer)).logSegment; // only seq 0
  failsOnly(await verify(moved, w.ctx({ logSegment: segment })), 'log-inclusion', /seq 5 not found/);
});

test('an empty log segment counts as "not provided", not as a failed lookup', async () => {
  const w = await world();
  const { att } = await reissue(w.att, w.agent.signer);
  const v = await verify(att, w.ctx({ logSegment: [] }));
  assert.equal(v.ok, true, v.reasons.join('; '));
  assert.match(check(v, 'log-inclusion')!.reason!, /self-consistent/);
});

// --- 3. anchoring --------------------------------------------------------------------------

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundle = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', 'conformance.json'), 'utf8'));
const anchored = bundle.cases.find((c: { name: string }) => c.name === 'anchored-valid');
const anchoredCtx = (extra: Partial<VerificationContext> = {}): VerificationContext => ({
  didResolver: InMemoryDidResolver.fromSnapshot(bundle.didDocs), grant: anchored.grant, logSegment: anchored.logSegment, now: new Date(bundle.now), ...extra,
});

test('strict anchoring without an anchor fails both anchor checks', async () => {
  const w = await world();
  const v = await verify(w.att, w.ctx({ requireAnchor: true }));
  assert.equal(check(v, 'merkle-inclusion')?.ok, false);
  assert.equal(check(v, 'merkle-inclusion')?.severity, 'required');
  failsOnly(v, 'anchor-notarization', /no anchor is present/);
});

test('without strict mode, a missing anchor is an informational pass', async () => {
  const w = await world();
  const c = check(await verify(w.att, w.ctx()), 'anchor-notarization')!;
  assert.deepEqual([c.ok, c.severity], [true, 'optional']);
});

test('an anchored receipt: the verifier verdict is binding; strict mode without a verifier fails', async () => {
  const yes = await verify(anchored.attestation, anchoredCtx({ anchorVerifier: { isNotarized: async () => true } }));
  assert.equal(yes.ok, true, yes.reasons.join('; '));
  assert.deepEqual([check(yes, 'anchor-notarization')!.ok, check(yes, 'anchor-notarization')!.severity], [true, 'required']);
  failsOnly(await verify(anchored.attestation, anchoredCtx({ anchorVerifier: { isNotarized: async () => false } })), 'anchor-notarization', /not confirmed/);
  failsOnly(await verify(anchored.attestation, anchoredCtx({ requireAnchor: true })), 'anchor-notarization', /no anchorVerifier/);
  const lax = check(await verify(anchored.attestation, anchoredCtx()), 'anchor-notarization')!;
  assert.deepEqual([lax.ok, lax.severity], [true, 'optional']);
});

test('a verifier is never asked about a root whose inclusion proof is broken', async () => {
  let asked = false;
  const broken = structuredClone(anchored.attestation);
  broken.proof.anchor.root = 'sha256:' + 'f'.repeat(64);
  const v = await verify(broken, anchoredCtx({ anchorVerifier: { isNotarized: async () => { asked = true; return true; } } }));
  assert.equal(asked, false);
  assert.equal(check(v, 'anchor-notarization')?.ok, false);
});

// --- 4/5. consent and scope ------------------------------------------------------------------

test('break-glass with no review obligation attached is refused, not treated as reviewed', async () => {
  const w = await world();
  const { att, logSegment } = await reissue(w.att, w.doctor.signer, (a) => {
    a.actor = { did: w.doctor.did, kind: 'human', role: 'DOCTOR' };
    a.consent = { ...a.consent, method: 'break-glass' };
    a.policy.obligations = [];
  });
  failsOnly(await verify(att, w.ctx({ logSegment })), 'consent', /no review obligation attached/);
  assert.match(check(await verify(att, w.ctx({ logSegment })), 'scope')!.reason!, /break-glass consent failed/);
});

async function breakGlass(
  w: Awaited<ReturnType<typeof world>>,
  approvedAt = AT,
  over: { expiresAt?: string; drawId?: number; action?: 'read' | 'write' } = {},
) {
  const approval = await signApproval({
    obligationId: 'obl.breakglass-review', reviewer: w.reviewer.did, subject: w.patient.did,
    action: over.action ?? 'read', drawId: over.drawId ?? 1,
    evidenceRef: 'case-17', approvedAt, expiresAt: over.expiresAt ?? new Date(Date.parse(approvedAt) + 7_200_000).toISOString(),
    nonce: 'n-1',
  }, w.reviewer.signer);
  return reissue(w.att, w.doctor.signer, (a) => {
    a.actor = { did: w.doctor.did, kind: 'human', role: 'DOCTOR' };
    a.consent = { ...a.consent, method: 'break-glass' };
    // a doctor's read also matches the clinical-read rule, hence min-necessary
    a.policy.obligations = [{ id: 'obl.min-necessary', fulfilled: true }, { id: 'obl.breakglass-review', fulfilled: true }];
    a.approvals = [approval];
  });
}

test('reviewed break-glass verifies, and still enforces scope and minimum-necessary', async () => {
  const w = await world();
  const ok = await breakGlass(w);
  const v = await verify(ok.att, w.ctx({ logSegment: ok.logSegment }));
  assert.equal(v.ok, true, v.reasons.join('; '));
  assert.match(check(v, 'consent')!.reason!, /human review discharged/);

  const wide = await reissue(ok.att, w.doctor.signer, (a) => { a.resource.fhir = ['Observation', 'Condition']; });
  failsOnly(await verify(wide.att, w.ctx({ logSegment: wide.logSegment })), 'scope', /resource fhir types exceed declared scope/);
  const noMin = await reissue(ok.att, w.doctor.signer, (a) => { a.scope.minimumNecessary = false; });
  failsOnly(await verify(noMin.att, w.ctx({ logSegment: noMin.logSegment })), 'scope', /minimumNecessary/);
});

test('approval age, authorized reviewers and the validity window are judged at issuedAt', async () => {
  const w = await world();
  const { att, logSegment } = await breakGlass(w, '2026-06-01T11:00:00Z'); // an hour before AT
  failsOnly(await verify(att, w.ctx({ logSegment, approvalMaxAgeSeconds: 60 })), 'consent', /reviewer-signed approval.*stale/);
  assert.equal((await verify(att, w.ctx({ logSegment, approvalMaxAgeSeconds: 7200 }))).ok, true);
  failsOnly(await verify(att, w.ctx({ logSegment, authorizedReviewers: new Set(['did:nxid:7601ac81-43f0-57f9-a6b8-27bfec90299f']) })), 'consent', /not an authorized approver/);
  failsOnly(await verify(att, w.ctx({ logSegment, authorizedReviewers: undefined })), 'consent', /no authorized reviewers configured/);
  // a receipt stays valid evidence later: the approval is judged at issuedAt, not ctx.now
  assert.equal((await verify(att, w.ctx({ logSegment, approvalMaxAgeSeconds: 7200, now: new Date('2027-06-01T12:00:00Z') }))).ok, true);
});

test('an approval that expired before issuedAt, or names another record or action, does not verify', async () => {
  const w = await world();
  const expired = await breakGlass(w, '2026-06-01T11:00:00Z', { expiresAt: '2026-06-01T11:30:00Z' });
  failsOnly(await verify(expired.att, w.ctx({ logSegment: expired.logSegment })), 'consent', /expired when it was used/);
  const early = await breakGlass(w, '2026-06-01T13:00:00Z');
  failsOnly(await verify(early.att, w.ctx({ logSegment: early.logSegment })), 'consent', /before it was given/);
  const otherDraw = await breakGlass(w, AT, { drawId: 2 });
  failsOnly(await verify(otherDraw.att, w.ctx({ logSegment: otherDraw.logSegment })), 'consent', /draw 2, not 1/);
  const otherAction = await breakGlass(w, AT, { action: 'write' });
  failsOnly(await verify(otherAction.att, w.ctx({ logSegment: otherAction.logSegment })), 'consent', /action write, not read/);
});

test('an agent receipt that names itself as subject is not self-access', async () => {
  const w = await world();
  const forged = await reissue(w.att, w.agent.signer, (a) => {
    a.subject = w.agent.did;
    a.consent = { grantRef: `draw:1#${w.agent.did}`, method: 'patient-key', verifiedAt: AT };
    a.type = 'action';
    a.action = 'derive';
    a.binding = { inputsHash: `sha256:${'a'.repeat(64)}` };
    a.scope = { fhir: ['AttendeeList'], minimumNecessary: true };
  });
  failsOnly(await verify(forged.att, w.ctx({ logSegment: forged.logSegment })), 'consent', /self-access requires the patient actor/);
});

test('self-access still enforces scope and minimum-necessary', async () => {
  const w = await world();
  const own = await reissue(w.att, w.patient.signer, (a) => {
    a.actor = { did: w.patient.did, kind: 'human', role: 'PATIENT' };
    a.purpose = 'patient-access';
    a.resource.fhir = ['Observation', 'Condition'];
  });
  const v = await verify(own.att, w.ctx({ logSegment: own.logSegment }));
  assert.match(check(v, 'consent')!.reason!, /self-access/);
  failsOnly(v, 'scope', /resource fhir types exceed declared scope/);
  const noMin = await reissue(own.att, w.patient.signer, (a) => { a.resource.fhir = ['Observation']; a.scope.minimumNecessary = false; });
  failsOnly(await verify(noMin.att, w.ctx({ logSegment: noMin.logSegment })), 'scope', /minimumNecessary/);
});

async function withGrant(w: Awaited<ReturnType<typeof world>>, grant: Grant, edit: (a: Attestation) => unknown = unchanged, signer = w.agent.signer) {
  const { att, logSegment } = await reissue(w.att, signer, edit);
  return verify(att, { didResolver: w.dep.resolver, policies: w.dep.policies, now: clock(), logSegment, grant });
}

test('a grant for another reference, subject, grantee, draw or purpose does not authorize this receipt', async () => {
  const w = await world();
  const g = w.grant;
  failsOnly(await withGrant(w, await signGrant(unsignedWith(g, { grantRef: 'draw:9#did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816' }), w.patient.signer)), 'consent', /grantRef mismatch/);
  failsOnly(await withGrant(w, await signGrant(unsignedWith(g, { subject: w.other.did }), w.other.signer)), 'consent', /grant subject .* ≠ attestation subject/);
  failsOnly(await withGrant(w, g, (a) => { a.actor = { did: w.agentB.did, kind: 'agent', role: 'AGENT' }; }, w.agentB.signer), 'consent', /grant grantee .* ≠ actor/);
  failsOnly(await withGrant(w, await signGrant(unsignedWith(g, { resource: { drawId: 2 } }), w.patient.signer)), 'consent', /drawId mismatch/);
  failsOnly(await withGrant(w, g, (a) => { a.purpose = 'research'; }), 'consent', /purpose research not authorized/);
});

test('a grant whose signature no longer matches its content is refused', async () => {
  const w = await world();
  const widened: Grant = { ...w.grant, scope: { fhir: ['Observation', 'Condition'] } }; // edited after signing
  failsOnly(await withGrant(w, widened), 'consent', /grant signature/);
});

test('the receipt must stay inside the grant scope, the resource inside the receipt scope', async () => {
  const w = await world();
  failsOnly(await withGrant(w, w.grant, (a) => { a.resource.fhir = ['Observation', 'Condition']; }), 'scope', /resource fhir types exceed declared scope/);
  failsOnly(await withGrant(w, w.grant, (a) => { a.scope.minimumNecessary = false; }), 'scope', /minimumNecessary/);
});

// --- 6. freshness -----------------------------------------------------------------------------

const ms = (iso: string, deltaMs: number) => new Date(Date.parse(iso) + deltaMs).toISOString();

test('freshness boundaries are inclusive at exactly the clock skew, and fail one millisecond past it', async () => {
  const w = await world();
  const at = async (time: Partial<Attestation['time']>, skew = 60) => {
    const { att, logSegment } = await reissue(w.att, w.agent.signer, (a) => { a.time = { ...a.time, ...time }; });
    return check(await verify(att, w.ctx({ logSegment, clockSkewSeconds: skew })), 'freshness')!.ok;
  };
  const nb = w.att.time.notBefore;
  const ex = w.att.time.expiresAt;
  assert.equal(await at({ issuedAt: ms(nb, -60_000) }), true, 'issuedAt = notBefore - skew');
  assert.equal(await at({ issuedAt: ms(nb, -60_001) }), false, 'issuedAt < notBefore - skew');
  assert.equal(await at({ issuedAt: ms(ex, 60_000) }), true, 'issuedAt = expiresAt + skew');
  assert.equal(await at({ issuedAt: ms(ex, 60_001) }), false, 'issuedAt > expiresAt + skew');
  assert.equal(await at({ notBefore: ms(ex, 60_000), issuedAt: ms(ex, 60_000) }), true, 'notBefore = expiresAt + skew');
  assert.equal(await at({ notBefore: ms(ex, 60_001), issuedAt: ms(ex, 60_001) }), false, 'notBefore > expiresAt + skew');
  assert.equal(await at({ issuedAt: ms(nb, -30_000) }, 60), true, 'skew is in seconds');
});

test('currently-active is judged against ctx.now with the same inclusive skew', async () => {
  const w = await world();
  const active = async (now: string) => check(await verify(w.att, w.ctx({ now: new Date(now) })), 'currently-active')!.ok;
  const { notBefore: nb, expiresAt: ex } = w.att.time;
  assert.equal(await active(ms(nb, -60_000)), true);
  assert.equal(await active(ms(nb, -60_001)), false);
  assert.equal(await active(ms(ex, 60_000)), true);
  assert.equal(await active(ms(ex, 60_001)), false);
  // informational only: a receipt outside its window is still a valid historical fact
  assert.equal((await verify(w.att, w.ctx({ now: new Date(ms(ex, 3_600_000)) }))).ok, true);
});

// --- 7. policy ---------------------------------------------------------------------------------

test('a signed "deny" decision or an unfulfilled obligation never verifies', async () => {
  const w = await world();
  const deny = await reissue(w.att, w.agent.signer, (a) => { a.policy.decision = 'deny'; });
  failsOnly(await verify(deny.att, w.ctx({ logSegment: deny.logSegment })), 'policy', /policy decision is deny/);
  const open = await reissue(w.att, w.agent.signer, (a) => { a.policy.obligations = [{ id: 'obl.min-necessary', fulfilled: false }]; });
  failsOnly(await verify(open.att, w.ctx({ logSegment: open.logSegment })), 'policy', /unfulfilled obligations: obl\.min-necessary/);
});

test('the receipt must carry exactly the obligations the policy attaches', async () => {
  const w = await world();
  const dropped = await reissue(w.att, w.agent.signer, (a) => { a.policy.obligations = []; });
  failsOnly(await verify(dropped.att, w.ctx({ logSegment: dropped.logSegment })), 'policy', /omits policy obligations: obl\.min-necessary/);
  const invented = await reissue(w.att, w.agent.signer, (a) => { a.policy.obligations.push({ id: 'obl.custom', fulfilled: true }); });
  failsOnly(await verify(invented.att, w.ctx({ logSegment: invented.logSegment })), 'policy', /claims obligations the policy did not attach: obl\.custom/);
  const unknown = await reissue(w.att, w.agent.signer, (a) => { a.policy.version = '999'; });
  failsOnly(await verify(unknown.att, w.ctx({ logSegment: unknown.logSegment })), 'policy', /unknown policy/);
});

test('a human-review obligation flagged fulfilled without signed evidence is refused, even without a policy registry', async () => {
  const w = await world();
  const { att, logSegment } = await reissue(w.att, w.agent.signer, (a) => {
    a.policy.obligations.push({ id: 'obl.human-approval', fulfilled: true });
  });
  failsOnly(await verify(att, { didResolver: w.dep.resolver, grants: w.dep.grants, now: clock(), logSegment }), 'policy', /obl\.human-approval marked fulfilled without valid reviewer-signed approval/);
});

test('an owner\'s own write discharges human approval; their own read, or a break-glass flag, does not', async () => {
  const w = await world();
  const own = (action: Attestation['action'], obligation: string) => reissue(w.att, w.patient.signer, (a) => {
    a.actor = { did: w.patient.did, kind: 'human', role: 'PATIENT' };
    a.type = action === 'read' ? 'access' : 'action';
    a.action = action;
    a.purpose = 'patient-access';
    a.policy.obligations = [{ id: obligation, fulfilled: true }];
  });
  const noRegistry = (logSegment: LogEntry[]): VerificationContext => ({ didResolver: w.dep.resolver, now: clock(), logSegment });
  const write = await own('write', 'obl.human-approval');
  assert.equal(check(await verify(write.att, noRegistry(write.logSegment)), 'policy')!.ok, true);
  const read = await own('read', 'obl.human-approval');
  failsOnly(await verify(read.att, noRegistry(read.logSegment)), 'policy', /marked fulfilled without valid reviewer-signed approval/);
  const bg = await own('write', 'obl.breakglass-review');
  failsOnly(await verify(bg.att, noRegistry(bg.logSegment)), 'policy', /obl\.breakglass-review marked fulfilled/);
});

test('an agent naming itself as subject does not discharge human approval', async () => {
  const w = await world();
  const { att, logSegment } = await reissue(w.att, w.agent.signer, (a) => {
    a.subject = w.agent.did;
    a.type = 'action';
    a.action = 'write';
    a.policy.obligations = [{ id: 'obl.human-approval', fulfilled: true }];
  });
  const v = await verify(att, { didResolver: w.dep.resolver, now: clock(), logSegment });
  assert.equal(v.ok, false);
  assert.equal(check(v, 'consent')!.ok, false);
  assert.match(check(v, 'consent')!.reason ?? '', /self-access requires the patient actor/);
  assert.equal(check(v, 'policy')!.ok, false);
  assert.match(check(v, 'policy')!.reason ?? '', /obl\.human-approval marked fulfilled without valid reviewer-signed approval/);
});
