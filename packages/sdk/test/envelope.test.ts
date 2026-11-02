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
  const { recipient, decryptor } = generateRsaRecipient('did:nexifuse:patient/p');
  const sealed = seal(PHI, [recipient]);
  assert.equal(sealed.schema, 'nexifuse.sealed/v2');
  assert.equal(JSON.stringify(sealed).includes('BP 150/95'), false, 'ciphertext must not leak plaintext');
  const out = await open(sealed, decryptor);
  assert.equal(out.toString('utf8'), PHI);
});

test('X25519: seal to an agent DID, open with that DID private key', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nexifuse:agent/a');
  const sealed = seal(Buffer.from(PHI), [recipient]);
  const out = await open(sealed, decryptor);
  assert.equal(out.toString('utf8'), PHI);
});

test('multi-recipient: each DID can independently open the same record', async () => {
  const p = generateRsaRecipient('did:nexifuse:patient/p');
  const d = generateX25519Recipient('did:nexifuse:user/doc');
  const sealed = seal(PHI, [p.recipient, d.recipient]);
  assert.deepEqual(recipientsOf(sealed).sort(), ['did:nexifuse:patient/p', 'did:nexifuse:user/doc'].sort());
  assert.equal((await open(sealed, p.decryptor)).toString(), PHI);
  assert.equal((await open(sealed, d.decryptor)).toString(), PHI);
});

test('grant: addRecipient lets a new DID open it; revoke: removeRecipient stops them', async () => {
  const patient = generateRsaRecipient('did:nexifuse:patient/p');
  const doctor = generateRsaRecipient('did:nexifuse:user/doc');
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
  const patient = generateRsaRecipient('did:nexifuse:patient/p');
  const stranger = generateRsaRecipient('did:nexifuse:agent/evil');
  const sealed = seal(PHI, [patient.recipient]);
  await assert.rejects(() => open(sealed, stranger.decryptor), /not a recipient/);
});

test('tampering with the ciphertext is detected (GCM auth tag)', async () => {
  const patient = generateRsaRecipient('did:nexifuse:patient/p');
  const sealed = seal(PHI, [patient.recipient]);
  const parts = sealed.ciphertext.split(':');
  const data = Buffer.from(parts[2]!, 'base64');
  data[0] = data[0]! ^ 0xff; // flip a ciphertext byte
  const tampered = { ...sealed, ciphertext: `${parts[0]}:${parts[1]}:${data.toString('base64')}` };
  await assert.rejects(() => open(tampered, patient.decryptor));
});

test('a wrap that carries a content key of the wrong size is refused by name', async () => {
  const patient = generateRsaRecipient('did:nexifuse:patient/p');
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
  const patient = generateRsaRecipient('did:nexifuse:patient/p');
  const outsider = generateRsaRecipient('did:nexifuse:agent/x');
  const newbie = generateRsaRecipient('did:nexifuse:user/n');
  const sealed = seal(PHI, [patient.recipient]);
  await assert.rejects(() => addRecipient(sealed, outsider.decryptor, newbie.recipient), /not a recipient/);
});
