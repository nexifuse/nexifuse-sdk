/**
 * Receipts as W3C Verifiable Credentials 2.0 with eddsa-jcs-2022 Data Integrity proofs.
 *
 * The cryptosuite is checked byte-for-byte against the W3C test vector (every intermediate
 * value, and the signed credential itself), so any conformant verifier accepts what the SDK
 * issues. Then receipts go through the round trip: issue, verify, recover the native
 * receipt, and run the full native verify() on it.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  base58Encode,
  base58Decode,
  multibaseDecode,
  canonicalize,
  ed25519FromSeed,
  ed25519DidKey,
  resolveEd25519DidKey,
  addDataIntegrityProof,
  verifyDataIntegrityProof,
  toReceiptCredential,
  issueReceiptCredential,
  verifyReceiptCredential,
  attestationFromCredential,
  createLocalDeployment,
  generateEd25519Signer,
  verify,
  type Signer,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const load = (f: string) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', f), 'utf8'));
const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

// --- base58 / did:key ------------------------------------------------------------------------

test('base58 matches Bitcoin Core vectors both ways', () => {
  for (const [hex, b58] of load('base58-bitcoin.json').vectors as [string, string][]) {
    assert.equal(base58Encode(Buffer.from(hex, 'hex')), b58, hex);
    assert.equal(base58Decode(b58).toString('hex'), hex.toLowerCase(), b58); // one vector writes hex in uppercase
  }
  assert.throws(() => base58Decode('0OIl'), /invalid character/);
  assert.throws(() => multibaseDecode('m' + 'abc'), /only base58btc/);
});

test('did:key resolves Ed25519 keys and rejects anything else', () => {
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const vm = ed25519DidKey(publicKey);
  assert.deepEqual(resolveEd25519DidKey(vm)?.export({ format: 'jwk' }), publicKey.export({ format: 'jwk' }));
  assert.ok(resolveEd25519DidKey(vm.split('#')[0]!), 'bare did:key');
  const [did, frag] = vm.split('#') as [string, string];
  assert.equal(resolveEd25519DidKey(`${did}#z6MkOther`), null, 'fragment names another key');
  assert.equal(resolveEd25519DidKey('did:key:z0invalid'), null);
  assert.equal(resolveEd25519DidKey('did:web:example.com'), null);
  const x = crypto.generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x!;
  const x25519Key = 'z' + base58Encode(Buffer.concat([Buffer.from([0xec, 0x01]), Buffer.from(x, 'base64url')]));
  assert.equal(resolveEd25519DidKey(`did:key:${x25519Key}`), null, 'X25519 multicodec');
  assert.throws(() => ed25519DidKey(crypto.generateKeyPairSync('x25519').publicKey), /expected an Ed25519 public key, got x25519/);
  assert.ok(frag.startsWith('z6Mk'));
});

// --- eddsa-jcs-2022 against the W3C vector -------------------------------------------------

interface W3cVector {
  keyPair: { privateKeyMultibase: string; publicKeyMultibase: string };
  unsigned: Record<string, unknown>;
  proofConfig: { verificationMethod: string; created: string };
  canonicalProofConfig: string;
  proofConfigHash: string;
  canonicalDocument: string;
  documentHash: string;
  combinedHash: string;
  signatureHex: string;
  proofValue: string;
  signed: Record<string, unknown> & { proof: Record<string, unknown> & { proofValue: string } };
}
const w3c = load('vc-di-eddsa-jcs-2022.json') as W3cVector;
const w3cSigner = (): Signer => {
  const priv = multibaseDecode(w3c.keyPair.privateKeyMultibase);
  assert.equal(priv.subarray(0, 2).toString('hex'), '8026', 'ed25519-priv multicodec');
  return ed25519FromSeed(priv.subarray(2), w3c.proofConfig.verificationMethod).signer;
};

test('W3C vector: every intermediate value of eddsa-jcs-2022', () => {
  const { proofValue: _p, ...options } = w3c.signed.proof;
  assert.equal(canonicalize(options), w3c.canonicalProofConfig);
  assert.equal(sha256(w3c.canonicalProofConfig), w3c.proofConfigHash);
  assert.equal(canonicalize(w3c.unsigned), w3c.canonicalDocument);
  assert.equal(sha256(w3c.canonicalDocument), w3c.documentHash);
  assert.equal(w3c.proofConfigHash + w3c.documentHash, w3c.combinedHash);
  assert.equal(base58Decode(w3c.proofValue.slice(1)).toString('hex'), w3c.signatureHex);
});

test('W3C vector: the SDK signs the unsigned credential into exactly the published one', async () => {
  const signed = await addDataIntegrityProof(w3c.unsigned, w3cSigner(), { created: w3c.proofConfig.created });
  assert.deepEqual(signed, w3c.signed);
});

test('W3C vector: the published credential verifies, resolved through did:key', async () => {
  assert.deepEqual(await verifyDataIntegrityProof(w3c.signed, resolveEd25519DidKey), { ok: true, verificationMethod: w3c.proofConfig.verificationMethod });
});

test('every way a Data Integrity proof can be wrong is reported, never thrown', async () => {
  const cases: [string, (d: any) => void, RegExp][] = [
    ['content changed', (d) => { d.credentialSubject.alumniOf = 'Elsewhere'; }, /signature does not verify/],
    ['proof option changed', (d) => { d.proof.created = '2024-01-01T00:00:00Z'; }, /signature does not verify/],
    ['proof purpose', (d) => { d.proof.proofPurpose = 'authentication'; }, /proofPurpose is authentication, expected assertionMethod/],
    ['cryptosuite', (d) => { d.proof.cryptosuite = 'eddsa-rdfc-2022'; }, /cryptosuite is not eddsa-jcs-2022/],
    ['proof type', (d) => { d.proof.type = 'Ed25519Signature2020'; }, /proof type is not DataIntegrityProof/],
    ['context order', (d) => { d['@context'] = [...d['@context']].reverse(); }, /does not start with the proof @context/],
    ['multibase', (d) => { d.proof.proofValue = `u${String(d.proof.proofValue).slice(1)}`; }, /only base58btc/],
    ['signature length', (d) => { d.proof.proofValue = 'z' + base58Encode(Buffer.alloc(63, 1)); }, /not a 64-byte Ed25519 signature/],
    ['created format', (d) => { d.proof.created = 'yesterday'; }, /not an XML Schema dateTime/],
    ['no verificationMethod', (d) => { delete d.proof.verificationMethod; }, /no verificationMethod/],
    ['no proofValue', (d) => { delete d.proof.proofValue; }, /no proofValue/],
    ['no proof', (d) => { delete d.proof; }, /no proof/],
  ];
  for (const [what, edit, reason] of cases) {
    const d = structuredClone(w3c.signed);
    edit(d);
    const v = await verifyDataIntegrityProof(d, resolveEd25519DidKey);
    assert.equal(v.ok, false, what);
    assert.match(v.reason!, reason, what);
  }
  assert.match((await verifyDataIntegrityProof(w3c.signed, () => null)).reason!, /cannot resolve verification method/);
  const xkey = crypto.generateKeyPairSync('x25519').publicKey;
  assert.match((await verifyDataIntegrityProof(w3c.signed, () => xkey)).reason!, /not an Ed25519 key/);
  assert.equal((await verifyDataIntegrityProof(w3c.signed, resolveEd25519DidKey, { expectedProofPurpose: 'authentication' })).ok, false);
});

test('adding a proof needs an Ed25519 signer with raw signing, a fresh document and a valid time', async () => {
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  const rsaSigner = { kid: 'did:x#k', alg: 'RS256' as const, signPayload: async () => '', signBytes: async (d: Buffer) => crypto.sign('sha256', d, rsa) };
  await assert.rejects(() => addDataIntegrityProof(w3c.unsigned, rsaSigner), /needs an Ed25519 signer/);
  const noRaw = { kid: 'did:x#k', alg: 'EdDSA' as const, signPayload: async () => '' };
  await assert.rejects(() => addDataIntegrityProof(w3c.unsigned, noRaw), /cannot produce raw signatures/);
  await assert.rejects(() => addDataIntegrityProof(w3c.signed, w3cSigner()), /already secured/);
  await assert.rejects(() => addDataIntegrityProof(w3c.unsigned, w3cSigner(), { created: 'now' }), /not an XML Schema dateTime/);
  const fresh = await addDataIntegrityProof(w3c.unsigned, w3cSigner());
  assert.match(fresh.proof.created!, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'default created is second-precision UTC');
});

// --- receipts as credentials --------------------------------------------------------------------

const AT = '2026-06-01T12:00:03Z';
async function world() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  const agentB = dep.registerIdentity({ did: 'did:nxid:96148992-a643-5b61-b0d1-32a27a8b06b9', role: 'AGENT', kind: 'agent', seed: 'b' });
  dep.putRecord({ drawId: 1, recordType: 'laboratory', ciphertext: 'ENC(1)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 1, scope: ['Observation'], purpose: ['treatment'] });
  const { attestation } = await dep.clientFor(agent, { clock: () => new Date(AT) }).access({
    subject: patient.did, resource: { drawId: 1, recordType: 'laboratory', fhir: ['Observation'] },
    purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  return { dep, agent, agentB, att: attestation };
}

test('a receipt issued as a credential verifies, and the recovered receipt passes native verify()', async () => {
  const { dep, agent, att } = await world();
  const vc = await issueReceiptCredential(att, agent.signer, { created: '2026-06-01T12:00:04Z' });
  assert.deepEqual(vc['@context'], ['https://www.w3.org/ns/credentials/v2']);
  assert.deepEqual(vc.type, ['VerifiableCredential', 'NexiFuseReceipt']);
  assert.equal(vc.issuer, att.actor.did);
  assert.equal(vc.credentialSubject.id, att.subject);
  assert.equal(vc.proof.verificationMethod, agent.kid);

  // survives a trip through JSON, as it would over the wire
  const wire = JSON.parse(JSON.stringify(vc));
  const v = await verifyReceiptCredential(wire, dep.resolver);
  assert.equal(v.ok, true, v.reason);
  assert.deepEqual(v.attestation, JSON.parse(JSON.stringify(att)));
  const native = await verify(v.attestation!, { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all(), now: new Date(AT) });
  assert.equal(native.ok, true, native.reasons.join('; '));

  // a generic Data Integrity verifier accepts it too: nothing NexiFuse-specific needed
  assert.equal((await verifyDataIntegrityProof(wire, (m) => dep.resolver.resolveKey(m))).ok, true);
});

test('a changed receipt, a foreign signer or a mismatched envelope does not verify', async () => {
  const { dep, agent, agentB, att } = await world();
  const vc = await issueReceiptCredential(att, agent.signer);

  const edited = structuredClone(vc);
  edited.credentialSubject.receipt.purpose = 'research';
  assert.match((await verifyReceiptCredential(edited, dep.resolver)).reason!, /signature does not verify/);

  // re-signed by another agent while still naming agent/a as issuer
  const { proof: _p, ...unsecured } = vc;
  const byB = await addDataIntegrityProof(unsecured, agentB.signer);
  assert.match((await verifyReceiptCredential(byB, dep.resolver)).reason!, /not by a key of the issuer/);

  // correctly signed, but the envelope disagrees with the receipt inside it
  const skewed = await addDataIntegrityProof({ ...unsecured, validUntil: '2099-01-01T00:00:00Z' }, agent.signer);
  assert.match((await verifyReceiptCredential(skewed, dep.resolver)).reason!, /validUntil is not the receipt expiresAt/);
  const otherSubject = await addDataIntegrityProof({ ...unsecured, credentialSubject: { ...vc.credentialSubject, id: 'did:nxid:b7226191-a766-525a-b26c-305f8cf6ae52' } }, agent.signer);
  assert.match((await verifyReceiptCredential(otherSubject, dep.resolver)).reason!, /credentialSubject.id is not the receipt subject/);

  await assert.rejects(() => issueReceiptCredential(att, agentB.signer), /issued by the receipt's actor/);
  const { signer: unknownKey } = generateEd25519Signer('did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816#key-9');
  assert.match((await verifyReceiptCredential(await issueReceiptCredential(att, unknownKey), dep.resolver)).reason!, /signature does not verify/);
});

test('malformed credentials are refused with a reason', async () => {
  const { dep, att } = await world();
  const base = toReceiptCredential(att) as unknown as Record<string, unknown>;
  const cases: [unknown, RegExp][] = [
    [null, /not a credential object/],
    [[], /not a credential object/],
    [{ ...base, '@context': ['https://example.com'] }, /@context must start with/],
    [{ ...base, type: ['VerifiableCredential'] }, /type must include/],
    [{ ...base, evidence: [] }, /missing issuer, credentialSubject.receipt or evidence/],
    [base, /proof is not by a key of the issuer/],
  ];
  for (const [vc, reason] of cases) assert.match((await verifyReceiptCredential(vc, dep.resolver)).reason!, reason);
  assert.deepEqual(attestationFromCredential(toReceiptCredential(att)), att);
});

// --- edges found by mutation testing ------------------------------------------------------------

test('proof timestamps: XML Schema dateTime with fractions or offsets, nothing around it', async () => {
  const signer = w3cSigner();
  for (const created of ['2023-02-24T23:36:38Z', '2023-02-24T23:36:38.123Z', '2023-02-24T23:36:38+02:00', '2023-02-24T23:36:38-05:30']) {
    const signed = await addDataIntegrityProof(w3c.unsigned, signer, { created });
    assert.equal((await verifyDataIntegrityProof(signed, resolveEd25519DidKey)).ok, true, created);
  }
  for (const created of ['x2023-02-24T23:36:38Z', '2023-02-24T23:36:38Zx', '2023-02-24 23:36:38Z', '2023-02-24T23:36Z', '2023-02-24T23:36:38+0200']) {
    await assert.rejects(() => addDataIntegrityProof(w3c.unsigned, signer, { created }), /not an XML Schema dateTime/, created);
  }
  const numeric = structuredClone(w3c.signed);
  numeric.proof.created = 20230224;
  assert.match((await verifyDataIntegrityProof(numeric, resolveEd25519DidKey)).reason!, /not an XML Schema dateTime/);
});

test('a document without @context gets a proof without one, and still verifies', async () => {
  const { '@context': _ctx, ...bare } = w3c.unsigned;
  const signed = await addDataIntegrityProof(bare, w3cSigner());
  assert.equal('@context' in signed.proof, false);
  assert.equal((await verifyDataIntegrityProof(signed, resolveEd25519DidKey)).ok, true);
});

test('the proof @context must be a prefix of the document @context, every entry in order', async () => {
  const signed = structuredClone(w3c.signed);
  signed['@context'] = ['https://www.w3.org/ns/credentials/v2', 'https://example.com/other'];
  assert.match((await verifyDataIntegrityProof(signed, resolveEd25519DidKey)).reason!, /does not start with the proof @context/);
  const array = structuredClone(w3c.signed) as Record<string, unknown>;
  array.proof = [w3c.signed.proof];
  assert.match((await verifyDataIntegrityProof(array, resolveEd25519DidKey)).reason!, /^no proof$/);
});

test('did:key: another key\'s fragment, junk around the id, and wrong-length keys give null, never a throw', () => {
  const a = ed25519DidKey(crypto.generateKeyPairSync('ed25519').publicKey);
  const b = ed25519DidKey(crypto.generateKeyPairSync('ed25519').publicKey);
  assert.equal(resolveEd25519DidKey(`${a.split('#')[0]}#${b.split('#')[1]}`), null);
  assert.equal(resolveEd25519DidKey(`x${a}`), null);
  assert.equal(resolveEd25519DidKey(`${a}x!`), null);
  const short = 'z' + base58Encode(Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.alloc(31, 7)]));
  assert.equal(resolveEd25519DidKey(`did:key:${short}`), null);
});

test('credential envelope: every field must match the receipt, and the evidence must be typed', async () => {
  const { dep, agent, agentB, att } = await world();
  const vc = await issueReceiptCredential(att, agent.signer);
  const { proof: _p, ...unsecured } = vc;
  const resign = async (edit: Record<string, unknown>, signer = agent.signer) =>
    verifyReceiptCredential(await addDataIntegrityProof({ ...unsecured, ...edit }, signer), dep.resolver);
  assert.match((await resign({ id: 'urn:nexifuse:attestation:att_other' })).reason!, /id is not the receipt id/);
  assert.match((await resign({ validFrom: '2020-01-01T00:00:00Z' })).reason!, /validFrom is not the receipt notBefore/);
  assert.match((await resign({ issuer: agentB.did }, agentB.signer)).reason!, /issuer is not the receipt actor/);
  assert.match((await resign({ evidence: [{ ...vc.evidence[0], type: [] }] })).reason!, /evidence type must include NexiFuseReceiptProof/);
  assert.match((await resign({ type: ['NexiFuseReceipt'] })).reason!, /type must include VerifiableCredential/);
  assert.match((await resign({ type: 'VerifiableCredential' })).reason!, /type must include/);
  assert.match((await resign({ issuer: 42 })).reason!, /missing issuer/);
  assert.match((await resign({ credentialSubject: { id: att.subject } })).reason!, /missing issuer, credentialSubject.receipt/);
  assert.match((await resign({ evidence: [null] })).reason!, /missing issuer, credentialSubject.receipt or evidence/);
});
