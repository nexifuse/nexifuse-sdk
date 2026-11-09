/**
 * reproducible evidence bundle. A third party, given only the committed bundle,
 * independently re-derives the Merkle root from the receipt, confirms the root is
 * anchored at the witness, ties it to the contract source checksum, and re-verifies
 * the receipt - all with zero trust in NexiFuse. Any tamper flips the verdict.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLocalDeployment,
  anchorBatch,
  SignedAnchorPublisher,
  SignedAnchorVerifier,
  generateEd25519Signer,
  verifyEvidenceBundle,
  sha256OfText,
  EVIDENCE_SCHEMA,
  decodeInclusion,
  type EvidenceBundle,
  type Attestation,
  type VerificationContext,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);
const CONTRACT_SRC = 'export circuit anchor_root(root: Bytes<32>): [] { /* ... */ }';

async function buildBundle() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:584d17ad-7b3c-5931-8461-f0c188165d8b', role: 'PATIENT', kind: 'human', seed: 'pe' });
  const agent = dep.registerIdentity({ did: 'did:nxid:cc210e6e-39df-5e52-90eb-e0826911aff9', role: 'AGENT', kind: 'agent', seed: 'ae' });
  dep.putRecord({ drawId: 4242, recordType: 'laboratory', ciphertext: 'ENC(4242)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 4242, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 4242, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });

  // Anchor via a signed notary (verifiable offline, no chain/wallet needed).
  const { signer: notary, publicKey } = generateEd25519Signer('did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8#key-1');
  dep.resolver.registerKey('did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8', 'did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8#key-1', publicKey, 'EdDSA');
  const seg = await dep.log.all();
  const entry = seg.find((e) => e.attId === attestation.id)!;
  const res = await anchorBatch([entry], new SignedAnchorPublisher(notary));

  const receipt: Attestation = JSON.parse(JSON.stringify(attestation));
  receipt.proof.anchor = res.proofs.get(entry.entryHash)!;
  const inclusionHandle = receipt.proof.anchor.inclusion;
  const proof = decodeInclusion(inclusionHandle).proof;

  const bundle: EvidenceBundle = {
    schema: EVIDENCE_SCHEMA,
    source: { commit: 'deadbeef', repo: 'nexifuse-sdk', generatedAt: AT },
    contract: {
      network: 'signed-notary',
      compactSource: { path: 'contract/anchor.compact', sha256: sha256OfText(CONTRACT_SRC) },
    },
    receipt,
    merkle: { algorithm: 'sha256', leaf: entry.entryHash, root: res.root, proof },
    anchor: { network: 'signed-notary', root: res.root, inclusion: inclusionHandle },
  };

  const ctx: VerificationContext = { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: seg, now: new Date(AT) };
  const anchorVerifier = new SignedAnchorVerifier(dep.resolver, ['did:nxid:e83d7866-5ee2-54ec-aab8-57b81250f0e8']);
  const readFileSha256 = async (p: string) => (p === 'contract/anchor.compact' ? sha256OfText(CONTRACT_SRC) : null);
  return { bundle, ctx, anchorVerifier, readFileSha256 };
}

test('a well-formed bundle verifies end to end', async () => {
  const { bundle, ctx, anchorVerifier, readFileSha256 } = await buildBundle();
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, anchorVerifier, readFileSha256 });
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter((c) => !c.ok)));
});

test('a tampered receipt root breaks Merkle inclusion', async () => {
  const { bundle, ctx, anchorVerifier, readFileSha256 } = await buildBundle();
  bundle.merkle.root = 'sha256:' + '0'.repeat(64);
  bundle.anchor.root = bundle.merkle.root;
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, anchorVerifier, readFileSha256 });
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, false);
});

test('an unconfirmed anchor fails strict bundle verification', async () => {
  const { bundle, ctx, readFileSha256 } = await buildBundle();
  // No anchorVerifier and no on-chain confirmer -> strict confirmation cannot pass.
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, readFileSha256 });
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'anchor-confirmed')?.ok, false);
});

test('a contract-source checksum mismatch is caught', async () => {
  const { bundle, ctx, anchorVerifier } = await buildBundle();
  const readFileSha256 = async () => sha256OfText('DIFFERENT SOURCE');
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, anchorVerifier, readFileSha256 });
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'contract-source-checksum')?.ok, false);
});

test('an on-chain confirmer (Midnight read-back) is honored', async () => {
  const { bundle, ctx, readFileSha256 } = await buildBundle();
  bundle.anchor.network = 'midnight';
  bundle.contract.network = 'midnight';
  bundle.contract.address = '073cc85c73cd4fcf3303447f2d9aadefef0821840f2629942665d77aab74cbcf';
  bundle.anchor.txId = 'mn-tx-123';
  bundle.anchor.blockHeight = 1770078;
  // Simulate the free on-chain read-back: the witness confirms the root.
  const confirmOnChain = async (_net: string, root: string) => ({ anchored: root === bundle.merkle.root, blockHeight: 1770078, confirmations: 12 });
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, confirmOnChain, readFileSha256 });
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter((c) => !c.ok)));
  assert.equal(v.checks.find((c) => c.name === 'anchor-confirmed')?.ok, true);
});

test('Midnight-shaped bundle without on-chain confirmation fails strict verify', async () => {
  const { bundle, ctx, readFileSha256 } = await buildBundle();
  bundle.anchor.network = 'midnight';
  bundle.contract.network = 'midnight';
  bundle.contract.address = '073cc85c73cd4fcf3303447f2d9aadefef0821840f2629942665d77aab74cbcf';
  bundle.anchor.txId = 'mn-tx-missing';
  // No confirmOnChain and no notary verifier → strict fail (Merkle alone is not enough).
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, readFileSha256 });
  assert.equal(v.ok, false);
  assert.equal(v.checks.find((c) => c.name === 'anchor-confirmed')?.ok, false);
});

test('a third party can tie receipt root to Midnight tx fields + contract checksum', async () => {
  const { bundle, ctx, readFileSha256 } = await buildBundle();
  bundle.anchor.network = 'midnight';
  bundle.contract.network = 'midnight';
  bundle.contract.address = '073cc85c73cd4fcf3303447f2d9aadefef0821840f2629942665d77aab74cbcf';
  bundle.contract.deploy = { txId: 'deploy-tx', blockHeight: 1770078 };
  bundle.anchor.txId = 'anchor-tx-abc';
  bundle.anchor.blockHeight = 1875000;
  const confirmOnChain = async (network: string, root: string) => {
    assert.equal(network, 'midnight');
    assert.equal(root, bundle.merkle.root);
    return { anchored: true, blockHeight: bundle.anchor.blockHeight };
  };
  const v = await verifyEvidenceBundle(bundle, { receiptCtx: ctx, confirmOnChain, readFileSha256 });
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter((c) => !c.ok)));
  assert.ok(bundle.anchor.txId);
  assert.ok(bundle.contract.address);
  assert.equal(v.checks.find((c) => c.name === 'contract-source-checksum')?.ok, true);
  assert.equal(v.checks.find((c) => c.name === 'merkle-inclusion')?.ok, true);
  assert.equal(v.checks.find((c) => c.name === 'anchor-confirmed')?.ok, true);
});
