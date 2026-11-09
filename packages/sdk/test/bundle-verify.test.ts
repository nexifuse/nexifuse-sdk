/**
 * The evidence bundle is the artefact a third party checks WITHOUT trusting us, so
 * every check in verifyEvidenceBundle() is load-bearing. These drive the failure
 * branches: a swapped receipt, a re-rooted anchor, an unconfirmed witness, a drifted
 * contract checksum. The happy path is already covered by evidence.test.ts.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  verifyEvidenceBundle,
  sha256OfText,
  EVIDENCE_SCHEMA,
  buildMerkle,
  createLocalDeployment,
  anchorBatch,
  SignedAnchorPublisher,
  SignedAnchorVerifier,
  ed25519FromSeed,
  type EvidenceBundle,
  type BundleVerifyOptions,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const ROOT_F = `sha256:${'f'.repeat(64)}`;

async function scenario() {
  const dep = createLocalDeployment();
  const clock = () => new Date(AT);
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(1423)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  const { attestation } = await nxf.access({
    subject: patient.did,
    resource: { drawId: 1423, fhir: ['Observation'] },
    purpose: 'treatment',
    scope: { fhir: ['Observation'] },
  });

  const { signer: notary, publicKey: notaryPub } = ed25519FromSeed(Buffer.alloc(32, 7), 'did:nxid:38f3e10b-5ec2-5472-906d-9296ecf7c3d9#key-1');
  dep.resolver.registerKey('did:nxid:38f3e10b-5ec2-5472-906d-9296ecf7c3d9', 'did:nxid:38f3e10b-5ec2-5472-906d-9296ecf7c3d9#key-1', notaryPub, 'EdDSA');

  const seg = await dep.log.all();
  const entry = seg.find((e) => e.attId === attestation.id)!;
  const res = await anchorBatch([entry], new SignedAnchorPublisher(notary));
  const anchorProof = res.proofs.get(entry.entryHash)!;
  const tree = buildMerkle([entry.entryHash]);

  const SOURCE = 'contract nexifuse { }';
  const bundle: EvidenceBundle = {
    schema: EVIDENCE_SCHEMA,
    source: { commit: 'deadbeef', repo: 'nexifuse-sdk' },
    contract: {
      network: 'signed-notary',
      compactSource: { path: 'evidence/contract/x.compact', sha256: sha256OfText(SOURCE) },
    },
    receipt: attestation,
    merkle: { algorithm: 'sha256', leaf: entry.entryHash, root: tree.root, proof: tree.proofFor(0) },
    anchor: { network: 'signed-notary', root: tree.root, inclusion: anchorProof.inclusion, txId: 'notary' },
  };

  const opts: BundleVerifyOptions = {
    receiptCtx: { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, now: new Date(AT), logSegment: seg },
    anchorVerifier: new SignedAnchorVerifier(dep.resolver),
    readFileSha256: async () => sha256OfText(SOURCE),
  };
  return { bundle, opts, dep, SOURCE };
}

const s = await scenario();
const clone = (): EvidenceBundle => JSON.parse(JSON.stringify(s.bundle));
const named = (v: { checks: { name: string; ok: boolean; reason?: string | undefined }[] }, n: string) =>
  v.checks.find((c) => c.name === n);

test('the baseline bundle verifies end to end', async () => {
  const v = await verifyEvidenceBundle(s.bundle, s.opts);
  assert.equal(v.ok, true, v.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.reason}`).join('; '));
});

test('a wrong schema short-circuits immediately', async () => {
  const b = clone();
  (b as any).schema = 'nexifuse.evidence/v99';
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.deepEqual(v.checks.map((c) => c.name), ['schema'], 'no further check should run');
});

test('leaf must equal the receipt entryHash', async () => {
  const b = clone();
  b.merkle.leaf = `sha256:${'a'.repeat(64)}`;
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.equal(named(v, 'leaf-binds-receipt')?.ok, false);
  assert.equal(named(v, 'merkle-inclusion')?.ok, false, 'inclusion must not pass on an unbound leaf');
});

test('a receipt swapped for another does not match the leaf', async () => {
  const other = await scenario();
  const b = clone();
  b.receipt = other.bundle.receipt;
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.equal(named(v, 'leaf-binds-receipt')?.ok, false);
});

test('a proof that does not reconstruct the root fails inclusion', async () => {
  const b = clone();
  b.merkle.proof = { ...b.merkle.proof, steps: [{ hash: 'c'.repeat(64), side: 'R' }] };
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.equal(named(v, 'merkle-inclusion')?.ok, false);
});

test('anchor evidence over a different root is caught', async () => {
  const b = clone();
  b.anchor.root = ROOT_F;
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.equal(named(v, 'anchor-root-matches')?.ok, false);
});

test('strict by default: no confirmer means the anchor is unconfirmed', async () => {
  const { anchorVerifier: _drop, ...rest } = s.opts;
  const v = await verifyEvidenceBundle(s.bundle, rest);
  assert.equal(v.ok, false);
  assert.match(named(v, 'anchor-confirmed')?.reason ?? '', /strict confirmation is required/);
});

test('non-strict explicitly skips confirmation', async () => {
  const { anchorVerifier: _drop, ...rest } = s.opts;
  const v = await verifyEvidenceBundle(s.bundle, { ...rest, requireConfirmedAnchor: false });
  assert.equal(named(v, 'anchor-confirmed')?.ok, true);
  assert.equal(v.ok, true, 'everything else still holds');
});

test('an on-chain confirmer that reports "not anchored" denies', async () => {
  const { anchorVerifier: _drop, ...rest } = s.opts;
  const v = await verifyEvidenceBundle(s.bundle, {
    ...rest,
    confirmOnChain: async () => ({ anchored: false }),
  });
  assert.equal(v.ok, false);
  assert.match(named(v, 'anchor-confirmed')?.reason ?? '', /not found at the on-chain witness/);
});

test('an on-chain confirmer that reports "anchored" passes and is preferred over the notary', async () => {
  let sawRoot = '';
  const v = await verifyEvidenceBundle(s.bundle, {
    ...s.opts,
    confirmOnChain: async (_n, root) => { sawRoot = root; return { anchored: true, blockHeight: 42 }; },
  });
  assert.equal(named(v, 'anchor-confirmed')?.ok, true);
  assert.equal(sawRoot, s.bundle.merkle.root, 'the confirmer must be asked about the merkle root');
});

test('a notary that refuses the root denies', async () => {
  const v = await verifyEvidenceBundle(s.bundle, {
    ...s.opts,
    anchorVerifier: { isNotarized: async () => false },
  });
  assert.equal(v.ok, false);
  assert.match(named(v, 'anchor-confirmed')?.reason ?? '', /not confirmed by the notary/);
});

test('contract source drift is caught', async () => {
  const v = await verifyEvidenceBundle(s.bundle, {
    ...s.opts,
    readFileSha256: async () => sha256OfText('contract nexifuse { /* edited */ }'),
  });
  assert.equal(v.ok, false);
  assert.match(named(v, 'contract-source-checksum')?.reason ?? '', /checksum mismatch/);
});

test('an unreadable contract source is reported, not ignored', async () => {
  const v = await verifyEvidenceBundle(s.bundle, { ...s.opts, readFileSha256: async () => null });
  assert.equal(v.ok, false);
  assert.match(named(v, 'contract-source-checksum')?.reason ?? '', /cannot read/);
});

test('asking for the checksum of a bundle with no contract source fails closed', async () => {
  const b = clone();
  delete b.contract.compactSource;
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.match(named(v, 'contract-source-checksum')?.reason ?? '', /names no contract source/);
});

test('a notary bundle with no contract source verifies when no checksum is asked for', async () => {
  const b = clone();
  delete b.contract.compactSource;
  const { readFileSha256: _drop, ...rest } = s.opts;
  const v = await verifyEvidenceBundle(b, rest);
  assert.equal(v.ok, true, v.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.reason}`).join('; '));
});

test('the checksum step is skipped when no reader is supplied', async () => {
  const { readFileSha256: _drop, ...rest } = s.opts;
  const v = await verifyEvidenceBundle(s.bundle, rest);
  assert.equal(named(v, 'contract-source-checksum'), undefined);
  assert.equal(v.ok, true);
});

test('a bundle whose receipt does not verify is rejected, and the verdict is surfaced', async () => {
  const b = clone();
  b.receipt.scope.fhir = ['Observation', 'Condition']; // exceeds the grant; breaks the signature too
  const v = await verifyEvidenceBundle(b, s.opts);
  assert.equal(v.ok, false);
  assert.equal(named(v, 'receipt-verdict')?.ok, false);
  assert.ok(v.receiptVerdict, 'the underlying receipt verdict must be returned for inspection');
  assert.equal(v.receiptVerdict?.ok, false);
});

test('sha256OfText is stable and prefixed', () => {
  assert.equal(sha256OfText('abc'), sha256OfText('abc'));
  assert.match(sha256OfText('abc'), /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(sha256OfText('abc'), sha256OfText('abd'));
});
