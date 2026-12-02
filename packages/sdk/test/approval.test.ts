/**
 * A human-review obligation (break-glass, high-risk write) is discharged ONLY by a
 * reviewer's signature — never by a caller-set `fulfilled: true`. verifyApproval()
 * is therefore a fail-closed gate, and each branch below is a distinct way to try
 * to manufacture or reuse approval: another obligation, subject, action or record,
 * outside its time window, from someone who is not an authorized reviewer, or twice
 * (threat model T-26). Every one must deny, with a reason.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  InMemoryDidResolver,
  LocalKeySigner,
  signApproval,
  verifyApproval,
  isObligationApproved,
  approvalSigningBody,
  resolveDischargedObligations,
  consumeApprovals,
  approvalNonceKey,
  InMemoryApprovalNonceStore,
  type ApprovalCheck,
  type SignedApproval,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const OBL = 'obl.breakglass-review';
const SUBJECT = 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d';
const ACTOR = 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816';
const REVIEWER = 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165';
const OTHER = 'did:nxid:d310806d-81cf-5b31-902a-bcd0300465fb';

const resolver = new InMemoryDidResolver();
function enrol(did: string): LocalKeySigner {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = `${did}#key-1`;
  resolver.registerKey(did, kid, publicKey, 'EdDSA');
  return new LocalKeySigner(privateKey, kid, 'EdDSA');
}
const reviewerSigner = enrol(REVIEWER);
const otherSigner = enrol(OTHER);
enrol(ACTOR);

const body = {
  obligationId: OBL,
  reviewer: REVIEWER,
  subject: SUBJECT,
  action: 'read' as const,
  drawId: 77,
  evidenceRef: 'case-4471',
  approvedAt: AT,
  expiresAt: '2026-06-01T12:30:03Z',
  nonce: 'n-1',
};
const good = await signApproval(body, reviewerSigner);
const check: ApprovalCheck = {
  obligationId: OBL,
  subject: SUBJECT,
  actorDid: ACTOR,
  action: 'read',
  drawId: 77,
  at: new Date(Date.parse(AT) + 60_000),
  authorizedReviewers: new Set([REVIEWER]),
};
const clone = (): SignedApproval => JSON.parse(JSON.stringify(good));

test('a correctly signed approval discharges its obligation', async () => {
  const v = await verifyApproval(good, resolver, check);
  assert.equal(v.ok, true, v.reason);
});

test('approvalSigningBody drops sig and nothing else', () => {
  const b = approvalSigningBody(good);
  assert.ok(!('sig' in b));
  assert.deepEqual(b, body);
});

const DENIALS: [string, (a: SignedApproval) => void, RegExp][] = [
  ['unsigned (empty sig)',      (a) => { a.sig = ''; },                       /unsigned/],
  ['sig missing entirely',      (a) => { delete (a as any).sig; },            /unsigned/],
  ['sig not a string',          (a) => { (a as any).sig = 42; },              /unsigned/],
  ['for a different obligation',(a) => { a.obligationId = 'obl.other'; },     /obligation/],
  ['about a different subject', (a) => { a.subject = 'did:nxid:6d86c40b-80e7-529b-a62d-bfe4c5983d12'; }, /subject/],
  ['for a different action',    (a) => { a.action = 'write'; },               /action write, not read/],
  ['naming no valid action',    (a) => { (a as any).action = 'delete'; },     /valid action/],
  ['for a different record',    (a) => { a.drawId = 78; },                    /draw 78, not 77/],
  ['naming no record',          (a) => { delete (a as any).drawId; },         /drawId/],
  ['without a nonce',           (a) => { a.nonce = ''; },                     /nonce/],
  ['malformed JWS',             (a) => { a.sig = 'not-a-jws'; },              /decode/],
];

for (const [name, mutate, reason] of DENIALS) {
  test(`denied: ${name}`, async () => {
    const a = clone();
    mutate(a);
    const v = await verifyApproval(a, resolver, check);
    assert.equal(v.ok, false, 'must deny');
    assert.match(v.reason ?? '', reason);
  });
}

test('denied: a reviewer cannot approve their own access', async () => {
  const v = await verifyApproval(good, resolver, { ...check, actorDid: REVIEWER });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /self-approval/);
});

// --- who may approve: a valid signature alone is not enough ---
test('denied: no reviewer list configured, so no approval counts', async () => {
  const v = await verifyApproval(good, resolver, { ...check, authorizedReviewers: undefined });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /no authorized reviewers configured/);
});

test('denied: reviewer outside the authorized set', async () => {
  const v = await verifyApproval(good, resolver, { ...check, authorizedReviewers: new Set([OTHER]) });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /not an authorized approver/);
});

test('denied: a properly signed approval from an identity that is not a reviewer', async () => {
  // OTHER holds a registered key, so the signature verifies; it is still not a reviewer.
  const fromOther = await signApproval({ ...body, reviewer: OTHER }, otherSigner);
  const v = await verifyApproval(fromOther, resolver, check);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /not an authorized approver/);
});

test('a lookup function can authorize reviewers, per obligation', async () => {
  const seen: string[] = [];
  const lookup = async (did: string, obligationId: string) => { seen.push(`${did} ${obligationId}`); return did === REVIEWER; };
  assert.equal((await verifyApproval(good, resolver, { ...check, authorizedReviewers: lookup })).ok, true);
  assert.deepEqual(seen, [`${REVIEWER} ${OBL}`]);
  const no = await verifyApproval(good, resolver, { ...check, authorizedReviewers: () => false });
  assert.match(no.reason ?? '', /not an authorized approver/);
});

test('denied: signed by someone other than the named reviewer', async () => {
  // A real signature, but from a different key than the `reviewer` field claims.
  const forged = await signApproval(body, otherSigner);
  const v = await verifyApproval(forged, resolver, check);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /signed by .*, not reviewer/);
});

test('denied: body altered after signing (payload no longer matches)', async () => {
  const a = clone();
  a.evidenceRef = 'case-9999'; // sig still valid over the ORIGINAL body
  const v = await verifyApproval(a, resolver, check);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /payload does not match/);
});

test('denied: widening the record or action after signing breaks the signature', async () => {
  // Matching the check is not enough: the signed body must match too.
  const a = clone();
  a.drawId = 78;
  const v = await verifyApproval(a, resolver, { ...check, drawId: 78 });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /payload does not match/);
});

test('denied: reviewer key cannot be resolved', async () => {
  const empty = new InMemoryDidResolver();
  const v = await verifyApproval(good, empty, check);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /cannot resolve reviewer key/);
});

test('denied: signature does not verify under the resolved key', async () => {
  // Same DID and kid, but the registry now holds a DIFFERENT public key.
  const swapped = new InMemoryDidResolver();
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  swapped.registerKey(REVIEWER, `${REVIEWER}#key-1`, publicKey, 'EdDSA');
  const v = await verifyApproval(good, swapped, check);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /signature mismatch|invalid/);
});

// --- the validity window: judged at the time of use, never the wall clock ---
const at = (iso: string) => ({ ...check, at: new Date(iso) });

test('accepted at both edges of the window, within the clock skew', async () => {
  assert.equal((await verifyApproval(good, resolver, at('2026-06-01T11:59:30Z'))).ok, true, '30s early is skew');
  assert.equal((await verifyApproval(good, resolver, at('2026-06-01T12:31:00Z'))).ok, true, '57s late is skew');
});

test('denied: used before it was given', async () => {
  const v = await verifyApproval(good, resolver, at('2026-06-01T11:58:00Z'));
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /before it was given/);
});

test('denied: used after it expired', async () => {
  const v = await verifyApproval(good, resolver, at('2026-06-01T13:00:00Z'));
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /expired/);
});

test('a smaller clock skew narrows the window', async () => {
  const v = await verifyApproval(good, resolver, { ...at('2026-06-01T12:31:00Z'), clockSkewSeconds: 0 });
  assert.match(v.reason ?? '', /expired/);
});

test('denied: expiresAt not after approvedAt', async () => {
  const a = await signApproval({ ...body, expiresAt: AT }, reviewerSigner);
  assert.match((await verifyApproval(a, resolver, check)).reason ?? '', /expiresAt must be after approvedAt/);
});

for (const [field, value] of [['approvedAt', 'last tuesday'], ['expiresAt', '2026-06-01'], ['approvedAt', '2026-06-01T25:00:00Z']] as const) {
  test(`denied: ${field}=${value} is not an RFC3339 time`, async () => {
    const a = await signApproval({ ...body, [field]: value }, reviewerSigner);
    assert.match((await verifyApproval(a, resolver, check)).reason ?? '', new RegExp(`${field} is not a valid time`));
  });
}

test('maxLifetimeSeconds refuses approvals with a long window', async () => {
  const long = await signApproval({ ...body, expiresAt: '2026-06-02T12:00:03Z' }, reviewerSigner);
  assert.equal((await verifyApproval(long, resolver, check)).ok, true, 'no cap unless asked');
  const v = await verifyApproval(long, resolver, { ...check, maxLifetimeSeconds: 3600 });
  assert.match(v.reason ?? '', /longer than 3600s/);
});

test('maxAgeSeconds refuses approvals older than that at the time of use', async () => {
  assert.equal((await verifyApproval(good, resolver, { ...check, maxAgeSeconds: 120 })).ok, true);
  const v = await verifyApproval(good, resolver, { ...check, maxAgeSeconds: 30 });
  assert.match(v.reason ?? '', /stale/);
});

// --- isObligationApproved: the set-level wrapper ---
test('isObligationApproved is false for undefined and empty lists', async () => {
  assert.equal(await isObligationApproved(undefined, resolver, check), false);
  assert.equal(await isObligationApproved([], resolver, check), false);
});

test('isObligationApproved finds a valid approval among invalid ones', async () => {
  const wrongObl = await signApproval({ ...body, obligationId: 'obl.other' }, reviewerSigner);
  const unsigned = { ...good, sig: '' };
  assert.equal(await isObligationApproved([wrongObl, unsigned, good], resolver, check), true);
});

test('isObligationApproved is false when no element discharges the obligation', async () => {
  const wrongObl = await signApproval({ ...body, obligationId: 'obl.other' }, reviewerSigner);
  const wrongSubject = await signApproval({ ...body, subject: 'did:nxid:47f590ec-684a-5554-897a-68d609380399' }, reviewerSigner);
  assert.equal(await isObligationApproved([wrongObl, wrongSubject], resolver, check), false);
});

test('replay to a different obligation is rejected even with a valid signature', async () => {
  // Captured approval for OBL replayed against a different obligation id.
  const v = await verifyApproval(good, resolver, { ...check, obligationId: 'obl.human-approval' });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /obligation/);
});

// --- one use: the nonce store ---
test('an approval is accepted once: the second use is refused', async () => {
  const store = new InMemoryApprovalNonceStore(() => new Date(AT));
  await consumeApprovals([good], store);
  await assert.rejects(() => consumeApprovals([good], store), /already used/);
});

test('used approvals are told apart by reviewer and nonce', async () => {
  const store = new InMemoryApprovalNonceStore(() => new Date(AT));
  const second = await signApproval({ ...body, nonce: 'n-2' }, reviewerSigner);
  const sameNonceOtherReviewer = await signApproval({ ...body, reviewer: OTHER }, otherSigner);
  await consumeApprovals([good, second, sameNonceOtherReviewer], store);
  assert.notEqual(approvalNonceKey(good), approvalNonceKey(sameNonceOtherReviewer));
});

test('the in-memory store forgets a key only a day after the approval expired', () => {
  let now = Date.parse(AT);
  const store = new InMemoryApprovalNonceStore(() => new Date(now));
  assert.equal(store.consume('k', '2026-06-01T12:30:03Z'), true);
  now += 23 * 3_600_000;
  assert.equal(store.consume('k', '2026-06-01T12:30:03Z'), false, 'still remembered');
  now += 2 * 3_600_000;
  assert.equal(store.consume('other', '2026-06-02T13:30:03Z'), true); // prunes 'k'
  assert.equal(store.consume('k', '2026-06-01T12:30:03Z'), true, 'forgotten once long expired');
});

test('resolveDischargedObligations refuses the same approval twice in one call', async () => {
  await assert.rejects(
    () => resolveDischargedObligations([good, good], resolver, { ...check, subject: SUBJECT }),
    /passed twice/,
  );
});

test('resolveDischargedObligations fails closed on any invalid approval', async () => {
  const wrongRecord = await signApproval({ ...body, drawId: 78 }, reviewerSigner);
  await assert.rejects(
    () => resolveDischargedObligations([good, wrongRecord], resolver, check),
    /invalid signed approval for obl.breakglass-review: approval is for draw 78/,
  );
  const ok = await resolveDischargedObligations([good], resolver, check);
  assert.deepEqual(ok.obligationIds, [OBL]);
});
