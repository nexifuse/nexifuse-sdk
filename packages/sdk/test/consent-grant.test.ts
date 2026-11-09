/**
 * Consent evidence, checked edge by edge. Mutation testing showed these rules could be
 * weakened without any test failing: who may sign a grant, the exact boundaries of its
 * validity window, and which version a historical lookup returns after revoke/re-grant.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  verifyGrantSig,
  grantValidAt,
  grantRefFor,
  signGrant,
  generateEd25519Signer,
  createLocalDeployment,
  InMemoryGrantStore,
  type Grant,
} from '../src/index.js';

const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });

const base = (over: Partial<Grant> = {}): Grant => ({
  grantRef: grantRefFor(1, agent.did),
  subject: patient.did,
  grantee: agent.did,
  resource: { drawId: 1 },
  scope: { fhir: ['Observation'] },
  purpose: ['treatment'],
  method: 'patient-key',
  issuedAt: '2026-01-01T00:00:00.000Z',
  ...over,
});

// --- who may sign -----------------------------------------------------------------------

test('a patient-signed grant verifies', async () => {
  assert.deepEqual(await verifyGrantSig(await signGrant(base(), patient.signer), dep.resolver), { ok: true });
});

test('an unsigned grant is refused', async () => {
  assert.deepEqual(await verifyGrantSig(base(), dep.resolver), { ok: false, reason: 'grant is unsigned' });
});

test('a grant the grantee signed for itself is refused: only the subject can consent', async () => {
  const v = await verifyGrantSig(await signGrant(base(), agent.signer), dep.resolver);
  assert.equal(v.ok, false);
  assert.match(v.reason!, /signed by did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816, not subject did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d/);
});

test('a grant whose subject key cannot be resolved is refused', async () => {
  const ghost = generateEd25519Signer('did:nxid:2c641a59-9e7a-5ac0-902a-d5062714a53c#key-1');
  const v = await verifyGrantSig(await signGrant(base({ subject: 'did:nxid:2c641a59-9e7a-5ac0-902a-d5062714a53c' }), ghost.signer), dep.resolver);
  assert.equal(v.ok, false);
  assert.match(v.reason!, /cannot resolve grant signing key did:nxid:2c641a59-9e7a-5ac0-902a-d5062714a53c#key-1/);
});

test('a grant edited after signing is refused before any signature math', async () => {
  const signed = await signGrant(base(), patient.signer);
  const v = await verifyGrantSig({ ...signed, purpose: ['treatment', 'research'] }, dep.resolver);
  assert.deepEqual(v, { ok: false, reason: 'grant signature payload does not match grant body' });
});

test('a grant with an undecodable signature is refused', async () => {
  const v = await verifyGrantSig({ ...base(), proof: { sig: 'not-a-jws' } }, dep.resolver);
  assert.equal(v.ok, false);
  assert.match(v.reason!, /^grant sig decode: /);
});

// --- validity window ----------------------------------------------------------------------

test('validity is inclusive at issuedAt and expiresAt, and revocation takes effect at its own instant', () => {
  const g = base({ issuedAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-02-01T00:00:00.000Z' });
  assert.deepEqual(grantValidAt(g, '2026-01-01T00:00:00.000Z'), { ok: true });
  assert.deepEqual(grantValidAt(g, '2025-12-31T23:59:59.999Z'), { ok: false, reason: 'grant not yet issued at time' });
  assert.deepEqual(grantValidAt(g, '2026-02-01T00:00:00.000Z'), { ok: true });
  assert.deepEqual(grantValidAt(g, '2026-02-01T00:00:00.001Z'), { ok: false, reason: 'grant expired before time' });
  const r = { ...g, revokedAt: '2026-01-15T00:00:00.000Z' };
  assert.deepEqual(grantValidAt(r, '2026-01-14T23:59:59.999Z'), { ok: true });
  assert.deepEqual(grantValidAt(r, '2026-01-15T00:00:00.000Z'), { ok: false, reason: 'grant revoked at/before time' });
  assert.deepEqual(grantValidAt(base(), '2099-01-01T00:00:00.000Z'), { ok: true }, 'no expiry means open-ended');
  assert.deepEqual(grantValidAt(g, 'not a time'), { ok: false, reason: 'invalid time' });
});

// --- historical lookup ------------------------------------------------------------------------

test('getAt returns the version in effect at each moment across grant, revoke and re-grant', async () => {
  const store = new InMemoryGrantStore();
  const ref = grantRefFor(1, agent.did);
  const other = grantRefFor(2, agent.did);
  await store.grant(base({ issuedAt: '2026-01-01T00:00:00.000Z' }));
  await store.grant(base({ grantRef: other, resource: { drawId: 2 }, issuedAt: '2026-01-01T00:00:00.000Z' }));
  await store.revoke(other, '2026-01-02T00:00:00.000Z'); // a different grant: must not touch ref
  await store.revoke(ref, '2026-01-10T00:00:00.000Z');
  await store.revoke(ref, '2026-01-11T00:00:00.000Z'); // a second revoke never moves revokedAt
  await store.grant(base({ issuedAt: '2026-01-20T00:00:00.000Z', scope: { fhir: ['Observation', 'Condition'] } }));

  assert.equal(await store.getAt(ref, '2025-12-31T23:59:59.999Z'), null, 'before any grant');
  assert.equal((await store.getAt(ref, '2026-01-01T00:00:00.000Z'))?.revokedAt, undefined, 'at issuance, not revoked');
  assert.equal((await store.getAt(ref, '2026-01-09T23:59:59.999Z'))?.revokedAt, undefined, 'revocation not yet happened');
  assert.equal((await store.getAt(ref, '2026-01-10T00:00:00.000Z'))?.revokedAt, '2026-01-10T00:00:00.000Z');
  assert.equal((await store.getAt(ref, '2026-01-19T00:00:00.000Z'))?.revokedAt, '2026-01-10T00:00:00.000Z');
  const regranted = await store.getAt(ref, '2026-01-20T00:00:00.000Z');
  assert.deepEqual(regranted?.scope.fhir, ['Observation', 'Condition'], 're-grant supersedes');
  assert.equal(regranted?.revokedAt, undefined, 'an old revocation does not carry over to the re-grant');
  assert.equal(await store.getAt(ref, 'garbage'), null);
  assert.equal(await store.getAt('draw:404#nobody', '2026-01-05T00:00:00.000Z'), null);

  assert.equal((await store.get(ref))?.issuedAt, '2026-01-20T00:00:00.000Z');
  assert.equal((await store.get(other))?.revokedAt, '2026-01-02T00:00:00.000Z');
  assert.deepEqual((await store.history(ref)).map((e) => e.kind), ['grant', 'revoke', 'revoke', 'grant']);
  assert.deepEqual((await store.snapshot()).map((g) => g.grantRef).sort(), [other, ref].sort());
});

test('validAt uses the historical version and reports why', async () => {
  const store = new InMemoryGrantStore();
  const ref = grantRefFor(1, agent.did);
  await store.grant(base({ issuedAt: '2026-01-01T00:00:00.000Z' }));
  await store.revoke(ref, '2026-01-10T00:00:00.000Z');
  const before = await store.validAt(ref, '2026-01-05T00:00:00.000Z');
  assert.equal(before.ok, true);
  assert.equal(before.grant?.grantRef, ref);
  assert.deepEqual(await store.validAt(ref, '2026-01-10T00:00:00.000Z'), { ok: false, reason: 'grant revoked at/before time', grant: { ...base(), revokedAt: '2026-01-10T00:00:00.000Z' } });
  assert.deepEqual(await store.validAt('draw:404#nobody', '2026-01-05T00:00:00.000Z'), { ok: false, reason: 'grant not found' });
});
