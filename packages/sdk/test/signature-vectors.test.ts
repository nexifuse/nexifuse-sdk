/**
 * The SDK's signature code against the published vectors: RFC 8032 (Ed25519), the JOSE
 * examples in RFC 7515 A.2 (RS256) and RFC 8037 A.4 (EdDSA), and all 150 Wycheproof
 * Ed25519 cases. Receipts, grants, approvals and credentials are all signed this way,
 * so a signature with a second valid spelling (s >= L, a non-canonical point) would let
 * one receipt carry two different signatures.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519FromSeed } from '../src/crypto/signer.js';
import { rawSignWith, verifySignature, decodeCompact, type JwsAlg } from '../src/crypto/jws.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = (f: string) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', f), 'utf8'));
const hex = (s: string) => Buffer.from(s, 'hex');

const rfc8032 = vectors('ed25519-rfc8032.json').tests as { name: string; secretKey: string; publicKey: string; message: string; signature: string }[];
const jose = vectors('jws-rfc7515-rfc8037.json').tests as { name: string; alg: JwsAlg; jwk: crypto.JsonWebKey; jws: string }[];
const wycheproof = vectors('wycheproof-ed25519.json').groups as {
  publicKey: string;
  tests: { tcId: number; comment: string; flags: string[]; msg: string; sig: string; result: 'valid' | 'invalid' }[];
}[];

const rawPublic = (k: crypto.KeyObject) => Buffer.from(k.export({ format: 'jwk' }).x!, 'base64url').toString('hex');

test('RFC 8032: every Ed25519 vector reproduces its public key and signature', async () => {
  assert.equal(rfc8032.length, 5);
  for (const v of rfc8032) {
    const { signer, publicKey } = ed25519FromSeed(hex(v.secretKey), 'did:example:rfc8032#k');
    assert.equal(rawPublic(publicKey), v.publicKey, v.name);
    assert.equal((await signer.signBytes(hex(v.message))).toString('hex'), v.signature, v.name);
    assert.ok(verifySignature('EdDSA', hex(v.message), publicKey, hex(v.signature)), v.name);
    // one flipped bit anywhere in the message or signature must fail
    const msg = hex(v.message);
    if (msg.length > 0) { msg[0]! ^= 1; assert.equal(verifySignature('EdDSA', msg, publicKey, hex(v.signature)), false, v.name); }
    const sig = hex(v.signature); sig[63]! ^= 0x80;
    assert.equal(verifySignature('EdDSA', hex(v.message), publicKey, sig), false, v.name);
  }
});

test('RFC 7515 A.2 and RFC 8037 A.4: the JWS examples sign byte for byte and verify', async () => {
  assert.deepEqual(jose.map((v) => v.alg), ['RS256', 'EdDSA']);
  for (const v of jose) {
    const [h, p, s] = v.jws.split('.') as [string, string, string];
    const input = Buffer.from(`${h}.${p}`, 'ascii');
    const privateKey = crypto.createPrivateKey({ key: v.jwk, format: 'jwk' });
    const publicKey = crypto.createPublicKey(privateKey);
    // Both algorithms are deterministic, so the SDK's signer must give the published bytes.
    assert.equal(Buffer.from(await rawSignWith(privateKey, v.alg)(input)).toString('base64url'), s, v.name);
    assert.ok(verifySignature(v.alg, input, publicKey, Buffer.from(s, 'base64url')), v.name);
    // The SDK's JWS profile also requires a kid, which these examples do not carry.
    assert.throws(() => decodeCompact(v.jws), /missing a string "kid"/, v.name);
  }
  const ed = jose.find((v) => v.alg === 'EdDSA')!;
  assert.equal(Buffer.from(ed.jwk.x!, 'base64url').length, 32);
  const { publicKey } = ed25519FromSeed(Buffer.from(ed.jwk.d!, 'base64url'), 'did:example:rfc8037#k');
  assert.equal(publicKey.export({ format: 'jwk' }).x, ed.jwk.x, 'the seed signer derives the RFC 8037 public key');
});

test('a signature is only checked with a key of its own type', () => {
  const rs = jose.find((v) => v.alg === 'RS256')!;
  const [h, p, s] = rs.jws.split('.') as [string, string, string];
  const rsaPublic = crypto.createPublicKey(crypto.createPrivateKey({ key: rs.jwk, format: 'jwk' }));
  const input = Buffer.from(`${h}.${p}`, 'ascii');
  assert.equal(verifySignature('EdDSA', input, rsaPublic, Buffer.from(s, 'base64url')), false, 'an RSA key never checks an EdDSA claim');
  const { publicKey } = ed25519FromSeed(hex(rfc8032[0]!.secretKey), 'did:example:k');
  assert.equal(verifySignature('RS256', hex(rfc8032[0]!.message), publicKey, hex(rfc8032[0]!.signature)), false);
});

test('Wycheproof Ed25519: all 150 cases, malleable and non-canonical signatures refused', () => {
  const all = wycheproof.flatMap((g) => g.tests);
  assert.equal(all.length, 150);
  assert.ok(all.some((t) => t.flags.includes('SignatureMalleability') && t.result === 'invalid'), 'the set includes s >= L cases');
  let checked = 0;
  for (const g of wycheproof) {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: hex(g.publicKey).toString('base64url') }, format: 'jwk' });
    for (const t of g.tests) {
      const ok = verifySignature('EdDSA', hex(t.msg), key, hex(t.sig));
      assert.equal(ok, t.result === 'valid', `tcId ${t.tcId} ${t.comment} [${t.flags.join(',')}]`);
      checked++;
    }
  }
  assert.equal(checked, 150);
});
