/**
 * Algorithm-confusion suite (RFC 8725 §3.1). verify() must take the signature
 * algorithm from the RESOLVED KEY, never from the attacker-supplied JOSE header.
 *
 * The regression these pin down: Node's one-shot `crypto.verify(null, ..)` — the
 * EdDSA code path — returns TRUE for a PKCS#1-v1.5 signature when handed an RSA
 * key. Before alg pinning, a token claiming `alg: "EdDSA"` verified against an
 * RSA key. The JOSE header is covered by the signing input, so this was defence
 * in depth rather than a live forgery, but the key must pick the algorithm.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { algForKey, b64url, decodeCompact, signCompact, verifyCompact } from '../src/index.js';

const ed = crypto.generateKeyPairSync('ed25519');
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const payload = Buffer.from(JSON.stringify({ hello: 'world' }), 'utf8');

/** Assemble a compact JWS with an arbitrary (possibly lying) header. */
function forge(header: Record<string, unknown>, key: crypto.KeyObject, digest: string | null): string {
  const h = b64url(Buffer.from(JSON.stringify(header), 'utf8'));
  const p = b64url(payload);
  const sig = crypto.sign(digest, Buffer.from(`${h}.${p}`, 'ascii'), key);
  return `${h}.${p}.${b64url(sig)}`;
}

test('the Node primitive really does accept an RSA signature on the EdDSA path', () => {
  // Documents WHY pinning is required; if Node ever fixes this, this test tells us.
  const input = Buffer.from('a.b', 'ascii');
  const sig = crypto.sign('sha256', input, rsa.privateKey);
  assert.equal(crypto.verify(null, input, rsa.publicKey, sig), true);
});

test('algForKey maps key type to its one permitted algorithm', () => {
  assert.equal(algForKey(ed.publicKey), 'EdDSA');
  assert.equal(algForKey(rsa.publicKey), 'RS256');
});

test('honestly signed tokens still verify for both key types', async () => {
  const edJws = await signCompact(payload, { alg: 'EdDSA', kid: 'k#1' }, (i) => crypto.sign(null, i, ed.privateKey));
  assert.equal(verifyCompact(edJws, ed.publicKey).ok, true);
  const rsaJws = await signCompact(payload, { alg: 'RS256', kid: 'k#1' }, (i) => crypto.sign('sha256', i, rsa.privateKey));
  assert.equal(verifyCompact(rsaJws, rsa.publicKey).ok, true);
});

test('RSA signature labelled EdDSA is rejected (the confusion attack)', () => {
  const jws = forge({ alg: 'EdDSA', kid: 'k#1' }, rsa.privateKey, 'sha256');
  const v = verifyCompact(jws, rsa.publicKey);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /alg mismatch/);
});

test('Ed25519 signature labelled RS256 is rejected', () => {
  const jws = forge({ alg: 'RS256', kid: 'k#1' }, ed.privateKey, null);
  const v = verifyCompact(jws, ed.publicKey);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /alg mismatch/);
});

test('alg "none" and unknown algs are rejected', () => {
  for (const alg of ['none', 'HS256', 'ES256', '']) {
    const jws = forge({ alg, kid: 'k#1' }, ed.privateKey, null);
    const v = verifyCompact(jws, ed.publicKey);
    assert.equal(v.ok, false, `alg=${alg} must not verify`);
    assert.match(v.reason ?? '', /alg mismatch/);
  }
});

test('a key type we do not support never verifies', () => {
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.equal(algForKey(ec.publicKey), null);
  const jws = forge({ alg: 'ES256', kid: 'k#1' }, ec.privateKey, 'sha256');
  const v = verifyCompact(jws, ec.publicKey);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? '', /unsupported key type/);
});

test('malformed headers are rejected before any key operation', () => {
  const p = b64url(payload);
  const bad = [
    `${b64url(Buffer.from('[]'))}.${p}.AAAA`,               // array, not object
    `${b64url(Buffer.from('null'))}.${p}.AAAA`,             // null
    `${b64url(Buffer.from('"str"'))}.${p}.AAAA`,            // string
    `${b64url(Buffer.from('{"kid":"k"}'))}.${p}.AAAA`,      // no alg
    `${b64url(Buffer.from('{"alg":"EdDSA"}'))}.${p}.AAAA`,  // no kid
    `${b64url(Buffer.from('{"alg":1,"kid":"k"}'))}.${p}.AAAA`, // non-string alg
    `${b64url(Buffer.from('not json'))}.${p}.AAAA`,
    `.${p}.AAAA`,                                            // empty header
    `${b64url(Buffer.from('{"alg":"EdDSA","kid":"k"}'))}.${p}.`, // empty signature
    'only.two',
    'a.b.c.d',
  ];
  for (const jws of bad) {
    assert.equal(verifyCompact(jws, ed.publicKey).ok, false, `must reject: ${jws.slice(0, 24)}`);
    assert.throws(() => decodeCompact(jws), `decodeCompact must throw: ${jws.slice(0, 24)}`);
  }
});
