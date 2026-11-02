/**
 * HPKE is only trustworthy if it is byte-identical to RFC 9180. This replays the RFC's
 * own test vector for our suite (mode_base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
 * AES-256-GCM): key derivation, encapsulation, every key-schedule output, and all 257
 * sealed messages in both directions. Then the failure paths.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  deriveKeyPair,
  x25519PrivateKeyFromRaw,
  setupBaseS,
  setupBaseR,
  sealWith,
  openWith,
  sealBase,
  openBase,
} from '../src/crypto/hpke.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundle = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', 'hpke-rfc9180.json'), 'utf8'));
const hex = (s: string) => Buffer.from(s, 'hex');
const rawPriv = (k: crypto.KeyObject) => Buffer.from(k.export({ format: 'jwk' }).d!, 'base64url');
const rawPub = (k: crypto.KeyObject) => Buffer.from(crypto.createPublicKey(k).export({ format: 'jwk' }).x!, 'base64url');

interface Vector {
  mode: number; kem_id: number; kdf_id: number; aead_id: number;
  info: string; ikmE: string; ikmR: string; skEm: string; skRm: string; pkEm: string; pkRm: string;
  enc: string; shared_secret: string; key_schedule_context: string; secret: string;
  key: string; base_nonce: string; exporter_secret: string;
  encryptions: { aad: string; ct: string; nonce: string; pt: string }[];
}

test('the vector file holds exactly our suite', () => {
  assert.equal(bundle.vectors.length, 1);
  const v: Vector = bundle.vectors[0];
  assert.deepEqual([v.mode, v.kem_id, v.kdf_id, v.aead_id], [0, 0x20, 0x01, 0x02]);
  assert.equal(v.encryptions.length, 257);
});

for (const v of bundle.vectors as Vector[]) {
  test('RFC 9180: DeriveKeyPair reproduces skEm/pkEm and skRm/pkRm', () => {
    const skE = deriveKeyPair(hex(v.ikmE));
    const skR = deriveKeyPair(hex(v.ikmR));
    assert.equal(rawPriv(skE).toString('hex'), v.skEm);
    assert.equal(rawPub(skE).toString('hex'), v.pkEm);
    assert.equal(rawPriv(skR).toString('hex'), v.skRm);
    assert.equal(rawPub(skR).toString('hex'), v.pkRm);
  });

  test('RFC 9180: sender and receiver reproduce enc and every key-schedule output', () => {
    const skE = x25519PrivateKeyFromRaw(hex(v.skEm));
    const skR = x25519PrivateKeyFromRaw(hex(v.skRm));
    const { enc, ctx: s } = setupBaseS(crypto.createPublicKey(skR), hex(v.info), skE);
    const r = setupBaseR(enc, skR, hex(v.info));
    assert.equal(enc.toString('hex'), v.enc);
    for (const ctx of [s, r]) {
      assert.equal(ctx.sharedSecret.toString('hex'), v.shared_secret);
      assert.equal(ctx.keyScheduleContext.toString('hex'), v.key_schedule_context);
      assert.equal(ctx.secret.toString('hex'), v.secret);
      assert.equal(ctx.key.toString('hex'), v.key);
      assert.equal(ctx.baseNonce.toString('hex'), v.base_nonce);
      assert.equal(ctx.exporterSecret.toString('hex'), v.exporter_secret);
    }
  });

  test('RFC 9180: all 257 encryptions seal to the published ciphertext and open back', () => {
    const skR = x25519PrivateKeyFromRaw(hex(v.skRm));
    const { ctx: s } = setupBaseS(crypto.createPublicKey(skR), hex(v.info), x25519PrivateKeyFromRaw(hex(v.skEm)));
    const r = setupBaseR(hex(v.enc), skR, hex(v.info));
    v.encryptions.forEach((e, seq) => {
      assert.equal(sealWith(s, seq, hex(e.aad), hex(e.pt)).toString('hex'), e.ct, `seal seq ${seq}`);
      assert.equal(openWith(r, seq, hex(e.aad), hex(e.ct)).toString('hex'), e.pt, `open seq ${seq}`);
    });
  });
}

// --- failure paths ------------------------------------------------------------------

const recipient = crypto.generateKeyPairSync('x25519');
const INFO = Buffer.from('test info');
const AAD = Buffer.from('test aad');

test('single-shot seal/open round-trips with a fresh ephemeral key each time', () => {
  const a = sealBase(recipient.publicKey, INFO, AAD, Buffer.from('content key'));
  const b = sealBase(recipient.publicKey, INFO, AAD, Buffer.from('content key'));
  assert.notEqual(a.enc.toString('hex'), b.enc.toString('hex'));
  assert.equal(openBase(a.enc, recipient.privateKey, INFO, AAD, a.ct).toString(), 'content key');
});

test('any change to ciphertext, aad, info, enc or key fails to open', () => {
  const { enc, ct } = sealBase(recipient.publicKey, INFO, AAD, Buffer.from('k'));
  const flipped = Buffer.from(ct);
  flipped[0]! ^= 1;
  const other = crypto.generateKeyPairSync('x25519');
  const otherEnc = sealBase(recipient.publicKey, INFO, AAD, Buffer.from('k')).enc;
  const cases: [string, () => Buffer][] = [
    ['ciphertext', () => openBase(enc, recipient.privateKey, INFO, AAD, flipped)],
    ['aad', () => openBase(enc, recipient.privateKey, INFO, Buffer.from('x'), ct)],
    ['info', () => openBase(enc, recipient.privateKey, Buffer.from('x'), AAD, ct)],
    ['enc', () => openBase(otherEnc, recipient.privateKey, INFO, AAD, ct)],
    ['key', () => openBase(enc, other.privateKey, INFO, AAD, ct)],
  ];
  for (const [what, run] of cases) assert.throws(run, /HPKE: decryption failed/, what);
});

test('malformed inputs are rejected, not silently accepted', () => {
  const { enc, ct } = sealBase(recipient.publicKey, INFO, AAD, Buffer.from('k'));
  assert.throws(() => openBase(enc.subarray(1), recipient.privateKey, INFO, AAD, ct), /encapsulated key must be 32 bytes/);
  assert.throws(() => openBase(enc, recipient.privateKey, INFO, AAD, ct.subarray(0, 15)), /shorter than the tag/);
  assert.throws(() => x25519PrivateKeyFromRaw(Buffer.alloc(31)), /32 bytes/);
  const ed = crypto.generateKeyPairSync('ed25519');
  assert.throws(() => sealBase(ed.publicKey, INFO, AAD, Buffer.from('k')), /must be an X25519 key/);
  assert.throws(() => openBase(enc, ed.privateKey, INFO, AAD, ct), /must be an X25519 key/);
  const { ctx } = setupBaseS(recipient.publicKey, INFO);
  assert.throws(() => sealWith(ctx, -1, AAD, Buffer.from('k')), /non-negative integer/);
});

test('a low-order encapsulated key (all-zero shared secret) is refused', () => {
  // The identity point: X25519 with it yields all zeros for any private key.
  const zeroPoint = Buffer.alloc(32);
  assert.throws(() => openBase(zeroPoint, recipient.privateKey, INFO, AAD, Buffer.alloc(48)), /HPKE|shared secret|failed/i);
});
