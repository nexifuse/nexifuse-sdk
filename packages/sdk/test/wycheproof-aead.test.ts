/**
 * The SDK's record and key-wrap encryption against Wycheproof: every AES-GCM case the
 * SDK's sizes allow (256-bit key, 96-bit IV, 128-bit tag) must match exactly and every
 * other size must be refused; and the RSA-OAEP-256 key unwrap must return the message for
 * every valid case and refuse every invalid one (bad padding, wrong length, and labels,
 * since the SDK always uses the empty label).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { aesGcmOpen, aesGcmSeal } from '../src/crypto/aead.js';
import { unwrapKeyWith } from '../src/crypto/envelope.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = (f: string) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', f), 'utf8'));
const hex = (s: string) => Buffer.from(s, 'hex');

type GcmCase = { tcId: number; comment: string; flags: string[]; key: string; iv: string; aad: string; msg: string; ct: string; tag: string; result: 'valid' | 'invalid' };
const gcm = vectors('wycheproof-aes-gcm.json').groups as { keySize: number; ivSize: number; tagSize: number; tests: GcmCase[] }[];
const oaep = vectors('wycheproof-rsa-oaep-2048-sha256.json') as {
  privateKeyPem: string;
  tests: { tcId: number; comment: string; flags: string[]; msg: string; ct: string; label: string; result: 'valid' | 'invalid' }[];
};

const opens = (t: GcmCase): Buffer | null => {
  try { return aesGcmOpen(hex(t.key), hex(t.iv), hex(t.ct), hex(t.tag), hex(t.aad)); } catch { return null; }
};

test('Wycheproof AES-GCM: every 256-bit / 96-bit-IV case decrypts or fails exactly as published', () => {
  const ours = gcm.filter((g) => g.keySize === 256 && g.ivSize === 96 && g.tagSize === 128).flatMap((g) => g.tests);
  assert.equal(ours.length, 66);
  assert.ok(ours.some((t) => t.flags.includes('ModifiedTag')), 'the set includes forged tags');
  for (const t of ours) {
    const got = opens(t);
    const label = `tcId ${t.tcId} ${t.comment} [${t.flags.join(',')}]`;
    if (t.result === 'valid') {
      assert.equal(got?.toString('hex'), t.msg, label);
      // and encryption is the exact inverse: same ciphertext, same tag
      const sealed = aesGcmSeal(hex(t.key), hex(t.iv), hex(t.msg), hex(t.aad));
      assert.equal(sealed.ct.toString('hex') + sealed.tag.toString('hex'), t.ct + t.tag, label);
    } else {
      assert.equal(got, null, label);
    }
  }
});

test('Wycheproof AES-GCM: every other key or IV size is refused, even a valid one', () => {
  const others = gcm.filter((g) => !(g.keySize === 256 && g.ivSize === 96)).flatMap((g) => g.tests);
  assert.equal(others.length, 316 - 66);
  for (const t of others) assert.equal(opens(t), null, `tcId ${t.tcId}: ${t.key.length * 4}-bit key, ${t.iv.length * 4}-bit IV`);
});

test('a truncated or extended tag is refused before decryption', () => {
  const t = gcm.find((g) => g.keySize === 256 && g.ivSize === 96)!.tests.find((x) => x.result === 'valid')!;
  for (const tag of [hex(t.tag).subarray(0, 12), hex(t.tag).subarray(0, 4), Buffer.concat([hex(t.tag), Buffer.alloc(1)])]) {
    assert.throws(() => aesGcmOpen(hex(t.key), hex(t.iv), hex(t.ct), tag, hex(t.aad)), /tag must be 16 bytes/);
  }
  assert.throws(() => aesGcmSeal(Buffer.alloc(16), Buffer.alloc(12), Buffer.alloc(0)), /key must be 32 bytes/);
  assert.throws(() => aesGcmSeal(Buffer.alloc(32), Buffer.alloc(16), Buffer.alloc(0)), /IV must be 12 bytes/);
});

test('Wycheproof RSA-OAEP-256: the key unwrap returns every valid message and refuses the rest', () => {
  const key = crypto.createPrivateKey(oaep.privateKeyPem);
  assert.equal(oaep.tests.length, 37);
  let unlabelledValid = 0;
  for (const t of oaep.tests) {
    let got: Buffer | null;
    try { got = unwrapKeyWith({ alg: 'RSA-OAEP-256', value: hex(t.ct).toString('base64') }, key); } catch { got = null; }
    const label = `tcId ${t.tcId} ${t.comment} [${t.flags.join(',')}]`;
    if (t.result === 'valid' && t.label === '') {
      assert.equal(got?.toString('hex'), t.msg, label);
      unlabelledValid++;
    } else {
      assert.equal(got, null, `${label}${t.label ? ' (labelled)' : ''} must be refused`);
    }
  }
  assert.ok(unlabelledValid >= 10, `${unlabelledValid} valid cases exercised`);
});
