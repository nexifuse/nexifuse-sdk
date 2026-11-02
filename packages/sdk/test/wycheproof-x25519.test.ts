/**
 * The SDK's X25519 wrapper (used by HPKE, X-Wing and the legacy wrap) against all 518
 * Wycheproof cases: twist points, non-canonical encodings, edge-case scalars, and the 31
 * low-order public keys whose shared secret is all zeros. Every non-zero case must give the
 * published secret; every all-zero case must be refused, including through HPKE.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { x25519, x25519PrivateKeyFromRaw, x25519PublicKeyFromRaw } from '../src/crypto/x25519.js';
import { openBase } from '../src/crypto/hpke.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const { tests } = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', 'wycheproof-x25519.json'), 'utf8')) as {
  tests: { tcId: number; flags: string[]; public: string; private: string; shared: string; result: string }[];
};
const hex = (s: string) => Buffer.from(s, 'hex');
const ZERO = '00'.repeat(32);

test('the vector file is the full Wycheproof X25519 set', () => {
  assert.equal(tests.length, 518);
  assert.equal(tests.filter((t) => t.shared === ZERO).length, 31);
});

test('every case with a non-zero secret reproduces the published shared secret', () => {
  for (const t of tests.filter((x) => x.shared !== ZERO)) {
    const got = x25519(x25519PrivateKeyFromRaw(hex(t.private)), x25519PublicKeyFromRaw(hex(t.public)));
    assert.equal(got.toString('hex'), t.shared, `tcId ${t.tcId} [${t.flags.join(',')}]`);
  }
});

test('every low-order public key is refused instead of yielding the all-zero secret', () => {
  for (const t of tests.filter((x) => x.shared === ZERO)) {
    assert.throws(
      () => x25519(x25519PrivateKeyFromRaw(hex(t.private)), x25519PublicKeyFromRaw(hex(t.public))),
      /all zeros|failed|invalid/i,
      `tcId ${t.tcId}`,
    );
  }
});

test('HPKE refuses a low-order encapsulated key before any key schedule runs', () => {
  for (const t of tests.filter((x) => x.shared === ZERO)) {
    // As the recipient: enc is the attacker-chosen low-order point.
    assert.throws(() => openBase(hex(t.public), x25519PrivateKeyFromRaw(hex(t.private)), Buffer.alloc(0), Buffer.alloc(0), Buffer.alloc(48)), /all zeros|failed|invalid/i, `tcId ${t.tcId}`);
  }
});

test('raw keys of the wrong size are rejected', () => {
  assert.throws(() => x25519PublicKeyFromRaw(Buffer.alloc(31)), /public key must be 32 bytes/);
  assert.throws(() => x25519PrivateKeyFromRaw(Buffer.alloc(33)), /private key must be 32 bytes/);
});
