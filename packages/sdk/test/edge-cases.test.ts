/**
 * Edge cases that mutation testing showed no test pinned down: each test here kills
 * mutants (deliberate one-token bugs) that survived the rest of the suite.
 */
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  decodeCompact,
  verifyCompact,
  b64url,
  isHashRef,
  isCommitmentRef,
  makeEntry,
  verifyChain,
  buildMerkle,
  verifyInclusion,
  GENESIS_PREV,
  seal,
  open,
  addRecipient,
  sealedFromLegacyEnvelopes,
  generateRsaRecipient,
  generateX25519Recipient,
  generateEd25519Signer,
  issue,
  MemoryLogStore,
  ShapeError,
} from '../src/index.js';
import { x25519 } from '../src/crypto/x25519.js';
import { sealBase, openBase } from '../src/crypto/hpke.js';
import { xwingSupported, xwingGenerateKeyPair, xwingPublicKeyToPem, xwingPrivateKeyToPem } from '../src/crypto/xwing.js';

// --- JWS parsing -------------------------------------------------------------------------

const seg = (json: string) => b64url(Buffer.from(json, 'utf8'));

test('decodeCompact rejects non-strings, wrong segment counts and empty header/signature', () => {
  assert.throws(() => decodeCompact(42 as unknown as string), /^Error: malformed compact JWS$/);
  assert.throws(() => decodeCompact('a.b'), /^Error: malformed compact JWS$/);
  assert.throws(() => decodeCompact('a.b.c.d'), /^Error: malformed compact JWS$/);
  assert.throws(() => decodeCompact('.cA.cw'), /empty header or signature/);
  assert.throws(() => decodeCompact(`${seg('{"alg":"EdDSA","kid":"k"}')}.cA.`), /empty header or signature/);
});

test('a JWS header must be a JSON object with string alg and kid', () => {
  const jws = (header: string) => `${seg(header)}.cA.cw`;
  for (const h of ['[]', 'null', '"EdDSA"', '42']) assert.throws(() => decodeCompact(jws(h)), /not a JSON object/, h);
  assert.throws(() => decodeCompact(jws('{bad')), /not valid JSON/);
  assert.throws(() => decodeCompact(jws('{"kid":"k"}')), /missing a string "alg"/);
  assert.throws(() => decodeCompact(jws('{"alg":"EdDSA"}')), /missing a string "kid"/);
  assert.equal(decodeCompact(jws('{"alg":"EdDSA","kid":"k"}')).header.kid, 'k');
});

test('verifyCompact names an unsupported key type instead of guessing an algorithm', async () => {
  const { signer } = generateEd25519Signer('did:x#k');
  const jws = await signer.signPayload(Buffer.from('p'));
  const v = verifyCompact(jws, crypto.generateKeyPairSync('x25519').publicKey);
  assert.deepEqual([v.ok, v.reason], [false, 'unsupported key type x25519']);
});

// --- hash references -----------------------------------------------------------------------

test('hash and commitment refs are matched whole, and only strings qualify', () => {
  const hex = 'a'.repeat(64);
  const sneaky = { toString: () => `sha256:${hex}` };
  for (const [fn, prefix] of [[isHashRef, 'sha256:'], [isCommitmentRef, 'kc:']] as const) {
    assert.equal(fn(`${prefix}${hex}`), true);
    assert.equal(fn(`${prefix}${hex}0`), false, 'trailing characters');
    assert.equal(fn(`x${prefix}${hex}`), false, 'leading characters');
    assert.equal(fn({ toString: () => `${prefix}${hex}` }), false, 'objects that stringify to a ref');
  }
  assert.equal(isHashRef(sneaky), false);
});

// --- hash chain and Merkle ------------------------------------------------------------------

test('a chain with a sequence gap is broken even when every hash links', () => {
  const e0 = makeEntry({ logId: 'l', seq: 0, prevHash: GENESIS_PREV, attId: 'a0', coreHash: 'sha256:' + '1'.repeat(64), actorSig: 's0' });
  const e2 = makeEntry({ logId: 'l', seq: 2, prevHash: e0.entryHash, attId: 'a2', coreHash: 'sha256:' + '2'.repeat(64), actorSig: 's2' });
  const v = verifyChain([e0, e2]);
  assert.equal(v.ok, false);
  assert.match(v.reason!, /seq mismatch: expected 1, got 2/);
});

/** RFC 6962 §2.1 Merkle Tree Hash, written independently from the SDK's builder. */
function mth(leaves: string[]): Buffer {
  const h = (...b: Buffer[]) => crypto.createHash('sha256').update(Buffer.concat(b)).digest();
  if (leaves.length === 1) return h(Buffer.from([0x00]), Buffer.from(leaves[0]!, 'utf8'));
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return h(Buffer.from([0x01]), mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

test('Merkle roots equal RFC 6962 Merkle Tree Hashes for 1 to 17 leaves, and every proof verifies', () => {
  for (let n = 1; n <= 17; n++) {
    const leaves = Array.from({ length: n }, (_, i) => `sha256:${String(i).padStart(64, '0')}`);
    const tree = buildMerkle(leaves);
    assert.equal(tree.root, 'sha256:' + mth(leaves).toString('hex'), `n=${n}`);
    for (let i = 0; i < n; i++) assert.equal(verifyInclusion(tree.proofFor(i), tree.root), true, `n=${n} i=${i}`);
  }
});

// --- HPKE / X25519 -------------------------------------------------------------------------

test('HPKE seals and opens an empty plaintext (ciphertext is exactly the tag)', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const { enc, ct } = sealBase(publicKey, Buffer.from('i'), Buffer.alloc(0), Buffer.alloc(0));
  assert.equal(ct.length, 16);
  assert.equal(openBase(enc, privateKey, Buffer.from('i'), Buffer.alloc(0), ct).length, 0);
});

test('the SDK refuses an all-zero X25519 secret itself, not only when OpenSSL does', () => {
  const a = crypto.generateKeyPairSync('x25519');
  const b = crypto.generateKeyPairSync('x25519');
  const dh = mock.method(crypto, 'diffieHellman', () => Buffer.alloc(32));
  try {
    assert.throws(() => x25519(a.privateKey, b.publicKey), /all zeros/);
  } finally {
    dh.mock.restore();
  }
  assert.equal(x25519(a.privateKey, b.publicKey).length, 32);
});

test('X-Wing keys use the exact SPKI/PKCS#8 encodings and 64-column PEM', { skip: !xwingSupported() && 'needs native ML-KEM' }, () => {
  const { secretKey, publicKey } = xwingGenerateKeyPair();
  const der = (pem: string) => Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
  const priv = der(xwingPrivateKeyToPem(secretKey));
  assert.equal(priv.subarray(0, 22).toString('hex'), '3034020100300d060b2b0601040183e62d81c87a0420');
  assert.equal(priv.length, 54);
  const pubPem = xwingPublicKeyToPem(publicKey);
  assert.equal(der(pubPem).subarray(0, 24).toString('hex'), '308204d4300d060b2b0601040183e62d81c87a038204c100');
  const body = pubPem.trim().split('\n').slice(1, -1);
  assert.ok(body.slice(0, -1).every((l) => l.length === 64) && body.at(-1)!.length <= 64);
});

// --- sealed records ------------------------------------------------------------------------

test('seal refuses an empty recipient list, and migration refuses an empty envelope list', () => {
  assert.throws(() => seal('x', []), /at least one recipient/);
  assert.throws(() => sealedFromLegacyEnvelopes({ encryptedData: 'a:b:c', envelopes: [] }), /no envelopes/);
});

test('key ids travel with envelopes through seal, grant and migration', async () => {
  const owner = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const doc = generateX25519Recipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const sealed = seal('x', [{ ...owner.recipient, kid: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d#enc-1' }]);
  assert.equal(sealed.recipients[0]!.kid, 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d#enc-1');
  const shared = await addRecipient(sealed, owner.decryptor, { ...doc.recipient, kid: 'did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668#enc-2' });
  assert.equal(shared.recipients[1]!.kid, 'did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668#enc-2');
  const migrated = sealedFromLegacyEnvelopes({ encryptedData: sealed.ciphertext, envelopes: [{ did: owner.recipient.did, envelope: sealed.recipients[0]!.wrap.value, kid: 'k9' }] });
  assert.equal(migrated.recipients[0]!.kid, 'k9');
});

test('granting an existing recipient again replaces its envelope instead of duplicating it', async () => {
  const owner = generateRsaRecipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const doc = generateX25519Recipient('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668');
  const once = await addRecipient(seal('x', [owner.recipient]), owner.decryptor, doc.recipient);
  const twice = await addRecipient(once, owner.decryptor, doc.recipient);
  assert.deepEqual(twice.recipients.map((r) => r.did), [owner.recipient.did, doc.recipient.did]);
  assert.equal((await open(twice, doc.decryptor)).toString(), 'x');
});

test('a content commitment with extra characters around it is malformed, not a mismatch', async () => {
  const { recipient, decryptor } = generateX25519Recipient('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d');
  const sealed = seal('x', [recipient]);
  for (const bad of [sealed.contentCommit + '0', ' ' + sealed.contentCommit]) {
    await assert.rejects(() => open({ ...sealed, contentCommit: bad }, decryptor), /no valid contentCommit/);
  }
});

// --- issuance ----------------------------------------------------------------------------

test('issue() rejects a malformed receipt before signing it or writing the log', async () => {
  const log = new MemoryLogStore('issue-test');
  let signed = 0;
  const { signer } = generateEd25519Signer('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816#key-1');
  const counting = { kid: signer.kid, alg: signer.alg, signPayload: async (p: Buffer) => { signed++; return signer.signPayload(p); } };
  const params = {
    type: 'access' as const,
    actor: { did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', kind: 'agent' as const, role: 'AGENT' as const },
    subject: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d',
    resource: { drawId: 1 },
    action: 'read' as const,
    purpose: 'treatment' as const,
    consent: { method: 'patient-key' as const, grantRef: 'draw:1#did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', verifiedAt: '2026-06-01T12:00:03.000Z' },
    policy: { id: 'pol.default', version: '3', decision: 'permit' as const, obligations: [] },
    signer: counting,
    log,
  };
  await assert.rejects(() => issue({ ...params, scope: { fhir: [], minimumNecessary: true } }), (e: unknown) => e instanceof ShapeError && e.message.includes('before issuance'));
  assert.equal(signed, 0, 'nothing signed');
  assert.deepEqual(await log.all(), [], 'nothing logged');
  const ok = await issue({ ...params, scope: { fhir: ['Observation'], minimumNecessary: true } });
  assert.equal(signed, 1);
  assert.equal((await log.all()).length, 1);
  assert.equal(ok.proof.log.seq, 0);
});
