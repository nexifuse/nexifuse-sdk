/**
 * A human-review obligation (break-glass, high-risk write) is discharged ONLY by a
 * reviewer's signature — never by a caller-set `fulfilled: true`. verifyApproval()
 * is therefore a fail-closed gate, and each branch below is a distinct way to try
 * to manufacture approval. Every one must deny, with a reason.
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
  type SignedApproval,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const OBL = 'obl.breakglass-review';
const SUBJECT = 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d';
const ACTOR = 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816';
const REVIEWER = 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165';

const resolver = new InMemoryDidResolver();
function enrol(did: string): LocalKeySigner {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = `${did}#key-1`;
  resolver.registerKey(did, kid, publicKey, 'EdDSA');
  return new LocalKeySigner(privateKey, kid, 'EdDSA');
}
const reviewerSigner = enrol(REVIEWER);
const otherSigner = enrol('did:nxid:d310806d-81cf-5b31-902a-bcd0300465fb');
enrol(ACTOR);

const body = {
  obligationId: OBL,
  reviewer: REVIEWER,
  subject: SUBJECT,
  evidenceRef: 'case-4471',
  approvedAt: AT,
  nonce: 'n-1',
};
const good = await signApproval(body, reviewerSigner);
const check = { obligationId: OBL, subject: SUBJECT, actorDid: ACTOR };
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

test('denied: reviewer outside the authorized set', async () => {
  const allowed = new Set(['did:nxid:27ecbe88-9864-53cc-8c62-59fd0e9774c9']);
  const v = await verifyApproval(good, resolver, { ...check, authorizedReviewers: allowed });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /not an authorized approver/);
});

test('accepted: reviewer inside the authorized set', async () => {
  const v = await verifyApproval(good, resolver, { ...check, authorizedReviewers: new Set([REVIEWER]) });
  assert.equal(v.ok, true, v.reason);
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

// --- freshness: only enforced when maxAgeSeconds is supplied ---
test('accepted: inside the freshness window', async () => {
  const now = new Date(Date.parse(AT) + 60_000);
  const v = await verifyApproval(good, resolver, { ...check, maxAgeSeconds: 3600, now });
  assert.equal(v.ok, true, v.reason);
});

test('denied: stale beyond the freshness window', async () => {
  const now = new Date(Date.parse(AT) + 7200_000);
  const v = await verifyApproval(good, resolver, { ...check, maxAgeSeconds: 3600, now });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /stale/);
});

test('denied: approvedAt is unparseable when freshness is enforced', async () => {
  const a = await signApproval({ ...body, approvedAt: 'last tuesday' }, reviewerSigner);
  const v = await verifyApproval(a, resolver, { ...check, maxAgeSeconds: 3600, now: new Date(AT) });
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /not a valid time/);
});

test('a stale approval still passes when no freshness window is set', async () => {
  const v = await verifyApproval(good, resolver, check);
  assert.equal(v.ok, true, 'freshness is opt-in; absence must not silently deny');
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
