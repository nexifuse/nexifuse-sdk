/**
 * Post-quantum hybrid key wrap: X-Wing (ML-KEM-768 + X25519) inside HPKE.
 *
 * X-Wing needs native ML-KEM (Node.js >= 24.7). On such a runtime these tests replay the
 * draft's X-Wing vectors and the HPKE-PQ vector, then drive sealed records end to end. On
 * an older runtime they skip, and one test checks that X-Wing fails loudly there.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  xwingSupported,
  xwingPublicKey,
  xwingGenerateKeyPair,
  xwingEncapsulate,
  xwingDecapsulate,
  xwingPublicKeyToPem,
  xwingPrivateKeyToPem,
  xwingPublicKeyFromPem,
  xwingPrivateKeyFromPem,
} from '../src/crypto/xwing.js';
import { hpkeSuiteId, keySchedule, sealBaseXWing, openBaseXWing } from '../src/crypto/hpke.js';
import {
  seal,
  open,
  addRecipient,
  unwrapKeyWith,
  generateRsaRecipient,
  generateX25519Recipient,
  generateXWingRecipient,
  generateXWingKeyPair,
  LocalDecryptor,
} from '../src/index.js';

const skip = xwingSupported() ? false : `needs native ML-KEM (Node.js >= 24.7), running ${process.version}`;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const load = (f: string) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', f), 'utf8'));
const hex = (s: string) => Buffer.from(s, 'hex');

// --- the X-Wing KEM against draft-connolly-cfrg-xwing-kem-11 ------------------------

const xw = load('xwing-draft11.json');

for (const [i, v] of (xw.vectors as { seed: string; pk: string; eseed: string; ct: string; ss: string }[]).entries()) {
  test(`X-Wing draft vector ${i + 1}: key derivation, decapsulation, X25519 half of encapsulation`, { skip }, () => {
    const sk = hex(v.seed);
    assert.equal(xwingPublicKey(sk).toString('hex'), v.pk);
    assert.equal(xwingDecapsulate(hex(v.ct), sk).toString('hex'), v.ss);
    // ML-KEM encapsulation cannot be derandomized through node:crypto, but the X25519
    // half can: ek_X = eseed[32:64] must reproduce ct_X.
    const { ciphertext } = xwingEncapsulate(hex(v.pk), hex(v.eseed).subarray(32));
    assert.equal(ciphertext.subarray(1088).toString('hex'), v.ct.slice(1088 * 2));
  });
}

test('X-Wing: fresh encapsulations round-trip and never repeat', { skip }, () => {
  const { secretKey, publicKey } = xwingGenerateKeyPair();
  const a = xwingEncapsulate(publicKey);
  const b = xwingEncapsulate(publicKey);
  assert.equal(a.ciphertext.length, 1120);
  assert.notEqual(a.ciphertext.toString('hex'), b.ciphertext.toString('hex'));
  assert.equal(xwingDecapsulate(a.ciphertext, secretKey).toString('hex'), a.sharedSecret.toString('hex'));
  // ML-KEM rejects implicitly: a wrong key yields an unrelated secret, not an error.
  const other = xwingGenerateKeyPair();
  assert.notEqual(xwingDecapsulate(a.ciphertext, other.secretKey).toString('hex'), a.sharedSecret.toString('hex'));
});

test('X-Wing: wrong sizes are rejected', { skip }, () => {
  const { secretKey, publicKey } = xwingGenerateKeyPair();
  assert.throws(() => xwingPublicKey(Buffer.alloc(31)), /private key must be 32 bytes/);
  assert.throws(() => xwingEncapsulate(publicKey.subarray(1)), /public key must be 1216 bytes/);
  assert.throws(() => xwingDecapsulate(Buffer.alloc(1119), secretKey), /ciphertext must be 1120 bytes/);
});

test('X-Wing keys encode as SPKI / PKCS#8 under the X-Wing OID and decode back', { skip }, () => {
  const { secretKey, publicKey } = xwingGenerateKeyPair();
  const pubPem = xwingPublicKeyToPem(publicKey);
  const privPem = xwingPrivateKeyToPem(secretKey);
  assert.ok(pubPem.startsWith('-----BEGIN PUBLIC KEY-----'));
  assert.deepEqual(xwingPublicKeyFromPem(pubPem), publicKey);
  assert.deepEqual(xwingPrivateKeyFromPem(privPem), secretKey);
  // OID 1.3.6.1.4.1.62253.25722 inside the DER
  const der = Buffer.from(pubPem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
  assert.ok(der.includes(hex('060b2b0601040183e62d81c87a')));
  // anything else is "not X-Wing", not an exception
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  assert.equal(xwingPublicKeyFromPem(rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString()), null);
  assert.equal(xwingPrivateKeyFromPem(rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()), null);
  assert.equal(xwingPublicKeyFromPem('not a pem'), null);
  const pem = (d: Buffer) => `-----BEGIN PUBLIC KEY-----\n${d.toString('base64')}\n-----END PUBLIC KEY-----\n`;
  assert.equal(xwingPublicKeyFromPem(pem(der.subarray(0, der.length - 1))), null, 'truncated');
  const wrongOid = Buffer.from(der);
  wrongOid[der.indexOf(hex('81c87a'))]! ^= 1;
  assert.equal(xwingPublicKeyFromPem(pem(wrongOid)), null, 'same length, different OID');
  assert.throws(() => xwingPublicKeyToPem(Buffer.alloc(10)), /1216 bytes/);
  assert.throws(() => xwingPrivateKeyToPem(Buffer.alloc(10)), /32 bytes/);
});

// --- HPKE with the X-Wing KEM against draft-ietf-hpke-pq -----------------------------

const pq = load('hpke-xwing.json');

test('HPKE-PQ vector: X-Wing public key, Decap, suite id, key schedule and encryptions', { skip }, () => {
  const v = pq.vectors[0];
  assert.deepEqual([v.mode, v.kem_id, v.kdf_id], [0, 0x647a, 1]);
  // Start from skRm: the SDK never derives keys from ikm (they are random), and HPKE-PQ's
  // DeriveKeyPair uses a labeled SHAKE256 derivation we deliberately do not implement.
  const sk = hex(v.skRm);
  assert.equal(xwingPublicKey(sk).toString('hex'), v.pkRm);
  const shared = xwingDecapsulate(hex(v.enc), sk);
  assert.equal(shared.toString('hex'), v.shared_secret);
  const suite = hpkeSuiteId(0x647a, v.aead_id);
  assert.equal(suite.toString('hex'), v.suite_id);
  const ctx = keySchedule(suite, shared, hex(v.info));
  assert.equal(ctx.key.toString('hex'), v.key);
  assert.equal(ctx.baseNonce.toString('hex'), v.base_nonce);
  assert.equal(ctx.exporterSecret.toString('hex'), v.exporter_secret);
  // The vector's AEAD is ChaCha20-Poly1305 (ours is AES-256-GCM, covered by RFC 9180).
  (v.encryptions as { aad: string; ct: string; pt: string }[]).forEach((e, seq) => {
    const nonce = Buffer.from(ctx.baseNonce);
    nonce.writeUInt32BE(nonce.readUInt32BE(8) ^ seq, 8);
    const c = crypto.createCipheriv('chacha20-poly1305', ctx.key, nonce, { authTagLength: 16 });
    c.setAAD(hex(e.aad), { plaintextLength: hex(e.pt).length });
    const ct = Buffer.concat([c.update(hex(e.pt)), c.final(), c.getAuthTag()]);
    assert.equal(ct.toString('hex'), e.ct, `seq ${seq}`);
  });
});

test('HPKE with X-Wing: seal/open round-trip, and every tampering fails', { skip }, () => {
  const { secretKey, publicKey } = xwingGenerateKeyPair();
  const info = Buffer.from('info');
  const aad = Buffer.from('aad');
  const { enc, ct } = sealBaseXWing(publicKey, info, aad, Buffer.from('content key'));
  assert.equal(openBaseXWing(enc, secretKey, info, aad, ct).toString(), 'content key');
  const flipped = Buffer.from(enc);
  flipped[0]! ^= 1; // ML-KEM ciphertext: implicit rejection -> wrong secret -> AEAD fails
  const other = xwingGenerateKeyPair().secretKey;
  for (const run of [
    () => openBaseXWing(flipped, secretKey, info, aad, ct),
    () => openBaseXWing(enc, other, info, aad, ct),
    () => openBaseXWing(enc, secretKey, Buffer.from('x'), aad, ct),
    () => openBaseXWing(enc, secretKey, info, Buffer.from('x'), ct),
  ]) {
    assert.throws(run, /HPKE: decryption failed/);
  }
});

// --- sealed records with post-quantum recipients --------------------------------------

test('a record sealed to an X-Wing recipient opens with its key', { skip }, async () => {
  const { recipient, decryptor } = generateXWingRecipient('did:nxid:48b8db1a-b228-5c1f-b12d-8e93db1fbfa8');
  assert.equal(recipient.alg, 'HPKE-XWING-SHA256-A256GCM');
  const sealed = seal('HbA1c 7.1', [recipient], { context: 'draw:1#did:nxid:48b8db1a-b228-5c1f-b12d-8e93db1fbfa8' });
  const wrap = sealed.recipients[0]!.wrap;
  assert.equal(wrap.alg, 'HPKE-XWING-SHA256-A256GCM');
  assert.equal(Buffer.from(wrap.value, 'base64').length, 1120 + 32 + 16);
  assert.equal((await open(sealed, decryptor, { context: 'draw:1#did:nxid:48b8db1a-b228-5c1f-b12d-8e93db1fbfa8' })).toString(), 'HbA1c 7.1');
});

test('classical and post-quantum recipients share one record', { skip }, async () => {
  const rsa = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const x25519 = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  const pq = generateXWingRecipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const sealed = seal('glucose 182', [rsa.recipient, x25519.recipient]);
  const shared = await addRecipient(sealed, rsa.decryptor, pq.recipient);
  for (const d of [rsa.decryptor, x25519.decryptor, pq.decryptor]) {
    assert.equal((await open(shared, d)).toString(), 'glucose 182');
  }
});

test('an X-Wing key pair from generateXWingKeyPair() works through LocalDecryptor', { skip }, async () => {
  const { publicKeyPem, privateKeyPem } = generateXWingKeyPair();
  const sealed = seal('x', [{ did: 'did:nxid:606c88d6-7ac6-572b-9225-1d22f749d70d', alg: 'HPKE-XWING-SHA256-A256GCM', publicKeyPem }]);
  assert.equal((await open(sealed, new LocalDecryptor('did:nxid:606c88d6-7ac6-572b-9225-1d22f749d70d', privateKeyPem))).toString(), 'x');
});

test('X-Wing and classical keys are never mixed up', { skip }, () => {
  const pq = generateXWingRecipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const x = generateX25519Recipient('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816');
  const pqSealed = seal('x', [pq.recipient]);
  const xSealed = seal('x', [x.recipient]);
  const { privateKey } = crypto.generateKeyPairSync('x25519');
  const pqSeed = { kind: 'x-wing' as const, seed: xwingGenerateKeyPair().secretKey };
  assert.throws(() => unwrapKeyWith(pqSealed.recipients[0]!.wrap, privateKey), /with a classical private key/);
  assert.throws(() => unwrapKeyWith(xSealed.recipients[0]!.wrap, pqSeed), /with an X-Wing private key/);
  assert.throws(() => unwrapKeyWith({ alg: 'HPKE-XWING-SHA256-A256GCM', value: Buffer.alloc(1167).toString('base64') }, pqSeed), /malformed X-Wing key wrap/);
  assert.throws(() => seal('x', [{ ...x.recipient, alg: 'HPKE-XWING-SHA256-A256GCM' }]), /not an X-Wing public key/);
});

// --- runtimes without ML-KEM ----------------------------------------------------------

test('without native ML-KEM, X-Wing fails loudly instead of degrading', { skip: xwingSupported() && 'runtime has ML-KEM' }, () => {
  assert.throws(() => xwingGenerateKeyPair(), /X-Wing needs native ML-KEM-768/);
  assert.throws(() => generateXWingRecipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668'), /X-Wing needs native ML-KEM-768/);
});
