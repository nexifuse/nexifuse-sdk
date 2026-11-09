/**
 * Signed-witness anchor: the batched Merkle root notarized by a trusted notary key
 * (no chain). Proves an attestation with a valid signed anchor verifies, and that a
 * forged root, a wrong/untrusted notary, or a required-but-missing anchor fail closed.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLocalDeployment,
  anchorBatch,
  verify,
  SignedAnchorPublisher,
  SignedAnchorVerifier,
  generateEd25519Signer,
  type Attestation,
  type VerificationContext,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

async function validAttestation() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(1423)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 1423, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });
  return { dep, attestation };
}

function ctx(dep: any, extra?: Partial<VerificationContext>): VerificationContext {
  return { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, now: new Date(AT), ...extra };
}

test('signed-witness anchor verifies against the notary key', async () => {
  const { dep, attestation } = await validAttestation();
  // register a notary identity in the same resolver
  const { signer: notary, publicKey } = generateEd25519Signer('did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8#key-1');
  dep.resolver.registerKey('did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8', 'did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8#key-1', publicKey, 'EdDSA');

  const seg = await dep.log.all();
  const entry = seg.find((e: any) => e.attId === attestation.id)!;
  const res = await anchorBatch([entry], new SignedAnchorPublisher(notary));

  const att: Attestation = JSON.parse(JSON.stringify(attestation));
  att.proof.anchor = res.proofs.get(entry.entryHash)!;

  const anchorVerifier = new SignedAnchorVerifier(dep.resolver, ['did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8']);
  const v = await verify(att, ctx(dep, { logSegment: seg, anchorVerifier }));
  assert.equal(v.ok, true, v.reasons.join('; '));
  // inclusion and external notarization are reported as SEPARATE checks.
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, true);
  const notar = v.checks.find((c) => c.name === 'anchor-notarization');
  assert.equal(notar?.ok, true);
  assert.equal(notar?.severity, 'required'); // with a verifier present, notarization is binding
});

test('forged anchor root is rejected', async () => {
  const { dep, attestation } = await validAttestation();
  const { signer: notary, publicKey } = generateEd25519Signer('did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8#key-1');
  dep.resolver.registerKey('did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8', 'did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8#key-1', publicKey, 'EdDSA');
  const seg = await dep.log.all();
  const entry = seg.find((e: any) => e.attId === attestation.id)!;
  const res = await anchorBatch([entry], new SignedAnchorPublisher(notary));
  const att: Attestation = JSON.parse(JSON.stringify(attestation));
  att.proof.anchor = { ...res.proofs.get(entry.entryHash)!, root: 'sha256:' + '0'.repeat(64) };
  const v = await verify(att, ctx(dep, { logSegment: seg, anchorVerifier: new SignedAnchorVerifier(dep.resolver) }));
  assert.equal(v.ok, false);
  // a wrong root breaks the inclusion proof itself
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, false);
});

test('an untrusted notary is rejected even with a valid signature', async () => {
  const { dep, attestation } = await validAttestation();
  const { signer: notary, publicKey } = generateEd25519Signer('did:nxid:b512c1d8-33f6-58f1-8898-776ec8cf9d1a#key-1');
  dep.resolver.registerKey('did:nxid:b512c1d8-33f6-58f1-8898-776ec8cf9d1a', 'did:nxid:b512c1d8-33f6-58f1-8898-776ec8cf9d1a#key-1', publicKey, 'EdDSA');
  const seg = await dep.log.all();
  const entry = seg.find((e: any) => e.attId === attestation.id)!;
  const res = await anchorBatch([entry], new SignedAnchorPublisher(notary));
  const att: Attestation = JSON.parse(JSON.stringify(attestation));
  att.proof.anchor = res.proofs.get(entry.entryHash)!;
  // only trust a different notary
  const verifier = new SignedAnchorVerifier(dep.resolver, ['did:nxid:c75b112e-133f-51d4-96b7-3b9369c27dd7']);
  const v = await verify(att, ctx(dep, { logSegment: seg, anchorVerifier: verifier }));
  assert.equal(v.ok, false);
  // inclusion is valid, but the notary is untrusted -> notarization fails
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, true);
  assert.equal(v.checks.find((c) => c.name === 'anchor-notarization')?.ok, false);
});

test('policy requiring an anchor fails closed when none is present', async () => {
  const { dep, attestation } = await validAttestation();
  const seg = await dep.log.all();
  const v = await verify(attestation, ctx(dep, { logSegment: seg, requireAnchor: true }));
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'anchor-notarization')?.ok, false);
});
