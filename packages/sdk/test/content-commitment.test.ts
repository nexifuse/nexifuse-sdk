/**
 * Receipts must not let their holder confirm a guess about the record.
 *
 * sealed/v1 stored sha256(plaintext) and write/read receipts bound to it. For a
 * low-entropy record ("positive", a yes/no flag, a short note) anyone holding the
 * record or ANY receipt could hash the handful of candidates and learn the content.
 * sealed/v2 replaces it with a keyed commitment only a recipient can recompute. These
 * tests pin that property, the v1 compatibility path, and the upgrade.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  seal,
  open,
  openWithCommitment,
  upgradeSealed,
  addRecipient,
  sealedFromLegacyEnvelopes,
  generateRsaRecipient,
  generateX25519Recipient,
  createLocalDeployment,
  inputsCommitmentOf,
  verifyInputsCommitment,
  inputsHashOf,
  isBindingRef,
  isCommitmentRef,
  validateShape,
  NexiFuseError,
  SEALED_SCHEMA,
  SEALED_SCHEMA_V1,
  type SealedRecord,
  type SealedRecordV1,
} from '../src/index.js';

const sha256Ref = (s: string | Buffer) => 'sha256:' + crypto.createHash('sha256').update(s).digest('hex');
const KC = /^kc:[0-9a-f]{64}$/;

function toV1(sealed: SealedRecord, contentHash?: string): SealedRecordV1 {
  return {
    schema: SEALED_SCHEMA_V1, alg: sealed.alg, ciphertext: sealed.ciphertext, recipients: sealed.recipients,
    ...(contentHash ? { contentHash } : {}),
  };
}

// --- the property that motivated v2 ------------------------------------------------

test('a low-entropy record cannot be guessed from the sealed record or its commitment', () => {
  const { recipient } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal('positive', [recipient]);
  const stored = JSON.stringify(sealed);
  for (const guess of ['positive', 'negative', 'inconclusive']) {
    const digest = sha256Ref(guess);
    assert.equal(stored.includes(digest.slice(7)), false, `sha256("${guess}") must not appear`);
    assert.notEqual(sealed.contentCommit, digest);
  }
  assert.equal(sealed.schema, SEALED_SCHEMA);
  assert.match(sealed.contentCommit, KC);
  assert.equal('contentHash' in sealed, false, 'v2 carries no plaintext hash');
});

test('the same plaintext sealed twice gets unrelated commitments (receipts do not link)', () => {
  const { recipient } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  assert.notEqual(seal('positive', [recipient]).contentCommit, seal('positive', [recipient]).contentCommit);
});

// --- open() checks the commitment ---------------------------------------------------

test('every recipient opens and gets the stored commitment back', async () => {
  const a = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const b = generateX25519Recipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const sealed = seal(Buffer.from('BP 150/95'), [a.recipient, b.recipient]);
  for (const d of [a.decryptor, b.decryptor]) {
    const { plaintext, contentCommit } = await openWithCommitment(sealed, d);
    assert.equal(plaintext.toString(), 'BP 150/95');
    assert.equal(contentCommit, sealed.contentCommit);
  }
});

test('a rewritten commitment is rejected', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal('negative', [recipient]);
  const last = sealed.contentCommit.endsWith('0') ? '1' : '0';
  const forged = { ...sealed, contentCommit: sealed.contentCommit.slice(0, -1) + last };
  await assert.rejects(() => open(forged, decryptor), /content commitment mismatch/);
});

test('a v2 record without a well-formed commitment fails closed', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal('x', [recipient]);
  for (const bad of [undefined, '', 'sha256:' + 'a'.repeat(64), 'kc:' + 'A'.repeat(64)]) {
    const rec = { ...sealed, contentCommit: bad } as unknown as SealedRecord;
    await assert.rejects(() => open(rec, decryptor), /no valid contentCommit/);
  }
});

test('an unknown schema fails closed', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const rec = { ...seal('x', [recipient]), schema: 'nexifuse.sealed/v9' } as unknown as SealedRecord;
  await assert.rejects(() => open(rec, decryptor), /unsupported sealed record schema/);
});

test('granting a recipient keeps the commitment, and the new recipient verifies it', async () => {
  const owner = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const doc = generateX25519Recipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const sealed = seal('glucose 182', [owner.recipient]);
  const shared = await addRecipient(sealed, owner.decryptor, doc.recipient);
  assert.equal(shared.schema, SEALED_SCHEMA);
  const { contentCommit } = await openWithCommitment(shared, doc.decryptor);
  assert.equal(contentCommit, sealed.contentCommit);
});

// --- v1 compatibility and upgrade ---------------------------------------------------

test('v1 records still open, and their hash is still checked', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const v2 = seal('HbA1c 7.1', [recipient]);
  const v1 = toV1(v2, sha256Ref('HbA1c 7.1'));
  assert.equal((await open(v1, decryptor)).toString(), 'HbA1c 7.1');
  // the commitment derived from a v1 record equals the v2 one: same key, same plaintext
  assert.equal((await openWithCommitment(v1, decryptor)).contentCommit, v2.contentCommit);
  await assert.rejects(() => open(toV1(v2, sha256Ref('HbA1c 9.9')), decryptor), /content hash mismatch/);
  assert.equal((await open(toV1(v2), decryptor)).toString(), 'HbA1c 7.1', 'hash is optional on v1');
});

test('upgradeSealed turns v1 into v2 without re-encrypting and drops the plaintext hash', async () => {
  const a = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const b = generateX25519Recipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const v2 = seal('positive', [a.recipient, b.recipient]);
  const v1 = toV1(v2, sha256Ref('positive'));
  const up = await upgradeSealed(v1, a.decryptor);
  assert.equal(up.schema, SEALED_SCHEMA);
  assert.equal(up.ciphertext, v1.ciphertext);
  assert.deepEqual(up.recipients, v1.recipients);
  assert.equal(up.contentCommit, v2.contentCommit);
  assert.equal(JSON.stringify(up).includes(sha256Ref('positive').slice(7)), false);
  assert.equal((await open(up, b.decryptor)).toString(), 'positive', 'other recipients still open it');
  assert.equal(await upgradeSealed(up, a.decryptor), up, 'v2 is returned unchanged');
});

test('a record migrated from the legacy split layout upgrades too', async () => {
  const owner = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const native = seal('legacy lab', [owner.recipient]);
  const migrated = sealedFromLegacyEnvelopes({
    encryptedData: native.ciphertext,
    envelopes: [{ did: owner.recipient.did, envelope: native.recipients[0]!.wrap.value }],
  });
  assert.equal(migrated.schema, SEALED_SCHEMA_V1);
  const up = await upgradeSealed(migrated, owner.decryptor);
  assert.equal(up.contentCommit, native.contentCommit);
});

test('only a recipient can upgrade a record', async () => {
  const owner = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const stranger = generateX25519Recipient('did:nxid:57dc4358-2894-52f3-917d-7fc93b0db9bd');
  const v1 = toV1(seal('x', [owner.recipient]));
  await assert.rejects(() => upgradeSealed(v1, stranger.decryptor), /not a recipient/);
});

// --- keyed commitments for caller-supplied inputs ----------------------------------

const KEY = crypto.randomBytes(32);

test('inputsCommitmentOf is keyed, deterministic and verifiable', () => {
  const c = inputsCommitmentOf({ note: 'positive' }, KEY);
  assert.match(c, KC);
  assert.equal(c, inputsCommitmentOf({ note: 'positive' }, KEY));
  assert.notEqual(c, inputsCommitmentOf({ note: 'positive' }, crypto.randomBytes(32)));
  assert.notEqual(c, inputsHashOf({ note: 'positive' }).replace('sha256:', 'kc:'));
  assert.equal(verifyInputsCommitment(c, { note: 'positive' }, KEY), true);
  assert.equal(verifyInputsCommitment(c, { note: 'negative' }, KEY), false);
  assert.equal(verifyInputsCommitment('kc:short', { note: 'positive' }, KEY), false);
});

test('inputsCommitmentOf separates raw bytes from JSON values', () => {
  // canonical JSON of the string x is the bytes "x" (with quotes): without domain
  // separation these two would commit identically.
  assert.notEqual(inputsCommitmentOf('x', KEY), inputsCommitmentOf(Buffer.from('"x"'), KEY));
  assert.equal(inputsCommitmentOf(new Uint8Array([1, 2]), KEY), inputsCommitmentOf(Buffer.from([1, 2]), KEY));
});

test('inputsCommitmentOf refuses short keys', () => {
  assert.throws(() => inputsCommitmentOf('x', 'too-short'), (e: unknown) => e instanceof NexiFuseError && e.message.includes('at least 32 bytes'));
  assert.match(inputsCommitmentOf('x', 'k'.repeat(32)), KC);
});

test('attest() accepts a keyed commitment and the receipt verifies', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  dep.putRecord({ drawId: 3, recordType: 'laboratory', ciphertext: 'ENC(3)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 3, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent);
  const inputsHash = inputsCommitmentOf({ summary: 'labs normal' }, KEY);
  const att = await nxf.attest({ action: 'derive', subject: patient.did, resource: { drawId: 3 }, purpose: 'treatment', scope: { fhir: ['Observation'] }, inputsHash });
  assert.equal(att.binding?.inputsHash, inputsHash);
  const v = await nxf.selfVerify(att);
  assert.equal(v.ok, true, v.reasons.join('; '));
  await assert.rejects(
    () => nxf.attest({ action: 'derive', subject: patient.did, resource: { drawId: 3 }, purpose: 'treatment', scope: { fhir: ['Observation'] }, inputsHash: 'kc:zz' }),
    (e: unknown) => e instanceof NexiFuseError && e.code === 'bad_binding',
  );
});

test('binding refs: kc and sha256 accepted, anything else rejected by shape', () => {
  assert.equal(isCommitmentRef('kc:' + 'a'.repeat(64)), true);
  assert.equal(isBindingRef('kc:' + 'a'.repeat(64)), true);
  assert.equal(isBindingRef('sha256:' + 'a'.repeat(64)), true);
  for (const bad of ['kc:' + 'A'.repeat(64), 'md5:' + 'a'.repeat(64), 'kc:' + 'a'.repeat(63), 'kc:' + 'a'.repeat(64) + '\n', 42]) {
    assert.equal(isBindingRef(bad), false, String(bad));
    const issues = validateShape({ binding: { inputsHash: bad } });
    assert.ok(issues.some((i) => i.path === 'binding.inputsHash'), `shape must reject ${String(bad)}`);
  }
  const ok = validateShape({ binding: { inputsHash: 'kc:' + 'b'.repeat(64) } });
  assert.equal(ok.some((i) => i.path === 'binding.inputsHash'), false);
});
