/**
 * Key wrapping and payload binding in sealed records.
 *
 *  - X25519 recipients get RFC 9180 HPKE wraps; the retired ad-hoc wrap still opens.
 *  - Wraps and payloads are parsed strictly (exact lengths, pinned GCM tag size).
 *  - A payload sealed with a record context opens only under that context, so a record
 *    moved to another draw or patient fails closed; unbound payloads keep the Hub's
 *    wire format.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  seal,
  open,
  upgradeSealed,
  unwrapKeyWith,
  sealedFromLegacyEnvelopes,
  generateRsaRecipient,
  generateX25519Recipient,
  LocalDecryptor,
  SEALED_SCHEMA,
  type RecipientKey,
  type SealedRecordV2,
  type WrapAlg,
} from '../src/index.js';

const CTX = 'draw:42#did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff';

/** The pre-HPKE X25519 wrap, reproduced here only to prove old records still open. */
function legacyX25519Wrap(contentKey: Buffer, publicKeyPem: string): string {
  const eph = crypto.generateKeyPairSync('x25519');
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey(publicKeyPem) });
  const kek = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), Buffer.from('nexifuse/x25519-kek'), 32));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  const wrapped = Buffer.concat([cipher.update(contentKey), cipher.final()]);
  const ephPub = eph.publicKey.export({ type: 'spki', format: 'der' });
  return Buffer.concat([Buffer.from([ephPub.length]), ephPub, iv, cipher.getAuthTag(), wrapped]).toString('base64');
}

/** A record's content key, recovered through the owner's decryptor. */
async function contentKeyOf(sealed: SealedRecordV2, d: LocalDecryptor): Promise<Buffer> {
  return d.unwrap(sealed.recipients.find((r) => r.did === d.did)!.wrap);
}

// --- HPKE key wrapping --------------------------------------------------------------

test('X25519 recipients get an HPKE wrap of exactly enc || ciphertext || tag', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  assert.equal(recipient.alg, 'HPKE-X25519-SHA256-A256GCM');
  const sealed = seal('labs', [recipient]);
  const wrap = sealed.recipients[0]!.wrap;
  assert.equal(wrap.alg, 'HPKE-X25519-SHA256-A256GCM');
  assert.equal(Buffer.from(wrap.value, 'base64').length, 32 + 32 + 16);
  assert.equal((await open(sealed, decryptor)).toString(), 'labs');
});

test('a key registered under the old X25519 label is now wrapped with HPKE', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  const legacyLabelled: RecipientKey = { ...recipient, alg: 'X25519-HKDF-A256GCM' };
  const sealed = seal('labs', [legacyLabelled]);
  assert.equal(sealed.recipients[0]!.wrap.alg, 'HPKE-X25519-SHA256-A256GCM');
  assert.equal((await open(sealed, decryptor)).toString(), 'labs');
});

test('a record wrapped with the retired X25519 scheme still opens', async () => {
  const owner = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const agent = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  const sealed = seal('old record', [owner.recipient]);
  const key = await contentKeyOf(sealed, owner.decryptor);
  const withLegacyWrap: SealedRecordV2 = {
    ...sealed,
    recipients: [...sealed.recipients, { did: agent.recipient.did, wrap: { alg: 'X25519-HKDF-A256GCM', value: legacyX25519Wrap(key, agent.recipient.publicKeyPem) } }],
  };
  assert.equal((await open(withLegacyWrap, agent.decryptor)).toString(), 'old record');
});

test('malformed or unknown wraps are rejected', () => {
  const { privateKey } = crypto.generateKeyPairSync('x25519');
  const b64 = (n: number) => Buffer.alloc(n, 7).toString('base64');
  assert.throws(() => unwrapKeyWith({ alg: 'HPKE-X25519-SHA256-A256GCM', value: b64(79) }, privateKey), /malformed HPKE key wrap/);
  assert.throws(() => unwrapKeyWith({ alg: 'HPKE-X25519-SHA256-A256GCM', value: b64(81) }, privateKey), /malformed HPKE key wrap/);
  assert.throws(() => unwrapKeyWith({ alg: 'X25519-HKDF-A256GCM', value: b64(10) }, privateKey), /malformed X25519 key wrap/);
  assert.throws(() => unwrapKeyWith({ alg: 'X25519-HKDF-A256GCM', value: '' }, privateKey), /malformed X25519 key wrap/);
  assert.throws(() => unwrapKeyWith({ alg: 'AES-KW' as WrapAlg, value: b64(40) }, privateKey), /unsupported key wrap alg/);
  const { recipient } = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  assert.throws(() => seal('x', [{ ...recipient, alg: 'ECDH-ES' as WrapAlg }]), /unsupported recipient key alg/);
});

// --- payload binding -----------------------------------------------------------------

test('a record sealed with a context opens only under that context', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  const sealed = seal('HbA1c 7.1', [recipient], { context: CTX });
  assert.ok(sealed.ciphertext.startsWith('ctx1:'));
  assert.equal((await open(sealed, decryptor, { context: CTX })).toString(), 'HbA1c 7.1');
  await assert.rejects(() => open(sealed, decryptor), /bound to its record context/);
  await assert.rejects(() => open(sealed, decryptor, { context: 'draw:43#did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff' }), /wrong record context/);
  await assert.rejects(() => open(sealed, decryptor, { context: 'draw:42#did:nxid:d9e06390-c9a1-5ac9-b257-8e8a12edf67d' }), /wrong record context/);
});

test('stripping the binding marker does not unbind the payload', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  const sealed = seal('HbA1c 7.1', [recipient], { context: CTX });
  const stripped = { ...sealed, ciphertext: sealed.ciphertext.slice('ctx1:'.length) };
  await assert.rejects(() => open(stripped, decryptor), /the ciphertext was altered/);
  await assert.rejects(() => open(stripped, decryptor, { context: CTX }), /the ciphertext was altered/);
});

test('without a context the payload keeps the Hub wire format and ignores any context', async () => {
  const { recipient, decryptor } = generateRsaRecipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  const sealed = seal('{"bp":"150/95"}', [recipient]);
  const [iv, tag, data] = sealed.ciphertext.split(':') as [string, string, string];
  assert.equal(sealed.ciphertext.split(':').length, 3);
  // The Hub's unbound form: plain AES-256-GCM, no associated data.
  const key = await contentKeyOf(sealed, decryptor);
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  assert.equal(Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString(), '{"bp":"150/95"}');
  assert.equal((await open(sealed, decryptor, { context: CTX })).toString(), '{"bp":"150/95"}');
});

test('a bound record rebuilt through the legacy path still needs, and opens with, its context', async () => {
  const owner = generateRsaRecipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  const sealed = seal('lab', [owner.recipient], { context: CTX });
  const rebuilt = sealedFromLegacyEnvelopes({
    encryptedData: sealed.ciphertext,
    envelopes: [{ did: owner.recipient.did, envelope: sealed.recipients[0]!.wrap.value }],
  });
  await assert.rejects(() => open(rebuilt, owner.decryptor), /bound to its record context/);
  assert.equal((await open(rebuilt, owner.decryptor, { context: CTX })).toString(), 'lab');
  const up = await upgradeSealed(rebuilt, owner.decryptor, { context: CTX });
  assert.equal(up.schema, SEALED_SCHEMA);
  assert.equal(up.contentCommit, sealed.contentCommit);
});

test('payload framing is parsed strictly', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  const sealed = seal('x', [recipient], { context: CTX });
  const [, iv, tag, data] = sealed.ciphertext.split(':') as [string, string, string, string];
  const shortTag = Buffer.from(tag, 'base64').subarray(0, 4).toString('base64');
  const variants = [
    `ctx1:${iv}:${shortTag}:${data}`, // truncated GCM tag
    `ctx1:${Buffer.alloc(8).toString('base64')}:${tag}:${data}`, // wrong IV size
    `ctx9:${iv}:${tag}:${data}`, // unknown marker
    `${iv}:${tag}`, // too few parts
  ];
  for (const ciphertext of variants) {
    await assert.rejects(() => open({ ...sealed, ciphertext }, decryptor, { context: CTX }), /malformed sealed payload/, ciphertext.slice(0, 12));
  }
});

test('context must be a non-empty string', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  assert.throws(() => seal('x', [recipient], { context: '' }), /non-empty string/);
  const sealed = seal('x', [recipient], { context: CTX });
  await assert.rejects(() => open(sealed, decryptor, { context: '' }), /non-empty string/);
});

test('an empty record round-trips, bound or not', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff');
  assert.equal((await open(seal('', [recipient]), decryptor)).length, 0);
  assert.equal((await open(seal('', [recipient], { context: CTX }), decryptor, { context: CTX })).length, 0);
});
