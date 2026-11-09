/**
 * DID envelope encryption: seal/open roundtrip (RSA + X25519), multi-recipient,
 * grant (add recipient) / revoke (remove recipient), wrong-DID cannot open, and
 * tamper detection (AES-GCM auth tag).
 */
import { test } from 'node:test';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {
  seal,
  open,
  addRecipient,
  removeRecipient,
  isRecipient,
  recipientsOf,
  generateRsaRecipient,
  generateX25519Recipient,
} from '../src/index.js';

const PHI = 'BP 150/95, HR 88, glucose 182 mg/dL - Jane Doe';

test('RSA-OAEP: seal to a DID, open with that DID private key', async () => {
  const { recipient, decryptor } = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal(PHI, [recipient]);
  assert.equal(sealed.schema, 'nexifuse.sealed/v2');
  assert.equal(JSON.stringify(sealed).includes('BP 150/95'), false, 'ciphertext must not leak plaintext');
  const out = await open(sealed, decryptor);
  assert.equal(out.toString('utf8'), PHI);
});

test('X25519: seal to an agent DID, open with that DID private key', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  const sealed = seal(Buffer.from(PHI), [recipient]);
  const out = await open(sealed, decryptor);
  assert.equal(out.toString('utf8'), PHI);
});

test('multi-recipient: each DID can independently open the same record', async () => {
  const p = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const d = generateX25519Recipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const sealed = seal(PHI, [p.recipient, d.recipient]);
  assert.deepEqual(recipientsOf(sealed).sort(), ['did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', 'did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668'].sort());
  assert.equal((await open(sealed, p.decryptor)).toString(), PHI);
  assert.equal((await open(sealed, d.decryptor)).toString(), PHI);
});

test('grant: addRecipient lets a new DID open it; revoke: removeRecipient stops them', async () => {
  const patient = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const doctor = generateRsaRecipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  let sealed = seal(PHI, [patient.recipient]);

  // doctor cannot open before the grant
  await assert.rejects(() => open(sealed, doctor.decryptor), /not a recipient/);

  // patient grants the doctor (re-wraps the content key to the doctor's public key)
  sealed = await addRecipient(sealed, patient.decryptor, doctor.recipient);
  assert.equal(isRecipient(sealed, doctor.recipient.did), true);
  assert.equal((await open(sealed, doctor.decryptor)).toString(), PHI);

  // patient revokes the doctor
  sealed = removeRecipient(sealed, doctor.recipient.did);
  assert.equal(isRecipient(sealed, doctor.recipient.did), false);
  await assert.rejects(() => open(sealed, doctor.decryptor), /not a recipient/);
  // patient still can
  assert.equal((await open(sealed, patient.decryptor)).toString(), PHI);
});

test('a non-recipient DID with a valid key of its own cannot open', async () => {
  const patient = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const stranger = generateRsaRecipient('did:nxid:2f1bfd2a-1d7f-5bdc-83f2-5d27cc2f5cda');
  const sealed = seal(PHI, [patient.recipient]);
  await assert.rejects(() => open(sealed, stranger.decryptor), /not a recipient/);
});

test('tampering with the ciphertext is detected (GCM auth tag)', async () => {
  const patient = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal(PHI, [patient.recipient]);
  const parts = sealed.ciphertext.split(':');
  const data = Buffer.from(parts[2]!, 'base64');
  data[0] = data[0]! ^ 0xff; // flip a ciphertext byte
  const tampered = { ...sealed, ciphertext: `${parts[0]}:${parts[1]}:${data.toString('base64')}` };
  await assert.rejects(() => open(tampered, patient.decryptor));
});

test('a wrap that carries a content key of the wrong size is refused by name', async () => {
  const patient = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal(PHI, [patient.recipient]);
  // A sender who controls the wrap can put any bytes in it; RSA-OAEP does not fix the length.
  const short = crypto.publicEncrypt(
    { key: patient.recipient.publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    crypto.randomBytes(16),
  );
  const bad = { ...sealed, recipients: [{ ...sealed.recipients[0]!, wrap: { alg: 'RSA-OAEP-256' as const, value: short.toString('base64') } }] };
  await assert.rejects(() => open(bad, patient.decryptor), /content key is not 32 bytes/);
});

test('a grantor who is not a recipient cannot share access', async () => {
  const patient = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const outsider = generateRsaRecipient('did:nxid:1a16720d-f213-5d9c-ad2b-18a1d1eefb13');
  const newbie = generateRsaRecipient('did:nxid:46d1f141-bb23-58f0-bcbd-8719a23f9e74');
  const sealed = seal(PHI, [patient.recipient]);
  await assert.rejects(() => addRecipient(sealed, outsider.decryptor, newbie.recipient), /not a recipient/);
});
