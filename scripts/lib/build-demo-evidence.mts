/**
 * Shared deterministic demo receipt → Merkle batch used by gen-evidence.
 * Fixed clock, fixed ULID RNG and a fixed notary seed, so regenerating the
 * bundle is byte-for-byte identical. CI asserts exactly that.
 */
import type { KeyObject } from 'node:crypto';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {
  createLocalDeployment,
  anchorBatch,
  SignedAnchorPublisher,
  ed25519FromSeed,
  decodeInclusion,
  EVIDENCE_SCHEMA,
  sha256OfText,
  type Attestation,
  type EvidenceBundle,
  type AnchorPublisher,
  type MerkleProof,
} from '../../packages/sdk/src/index.js';

/** Fixed demo instant - keeps ULID time + attestation windows stable. */
export const DEMO_AT_MS = Date.parse('2026-06-01T12:00:03.000Z');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

/** Zero RNG → deterministic attestation ids across regenerations. */
const zeroRng = (n: number) => new Uint8Array(n);

export interface DemoEvidenceParts {
  receipt: Attestation;
  leaf: string;
  root: string;
  proof: MerkleProof;
  inclusion: string;
  txRef: string;
  network: string;
  context: { didDocs: unknown[]; grants: unknown[]; logSegment: unknown[] };
  notaryPublicKey: KeyObject;
}

export async function sealNotaryDemo(): Promise<DemoEvidenceParts> {
  const dep = createLocalDeployment();
  const clock = () => new Date(DEMO_AT_MS);
  const patient = dep.registerIdentity({ did: 'did:nxid:f1da5f1a-14a7-5b19-9710-04e6c79f6ac0', role: 'PATIENT', kind: 'human', seed: 'demo-patient' });
  const agent = dep.registerIdentity({ did: 'did:nxid:ca5c24ac-23c3-5f1d-99a7-1195bc306ed6', role: 'AGENT', kind: 'agent', seed: 'demo-agent' });
  dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(1423)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock, ulidRng: zeroRng });
  const { attestation } = await nxf.access({
    subject: patient.did,
    resource: { drawId: 1423, fhir: ['Observation'] },
    purpose: 'treatment',
    scope: { fhir: ['Observation'] },
  });

  // A FIXED seed, not a fresh keypair: the notary signature is part of the committed
  // artefact, so generating a new key each run made the bundle differ byte-for-byte
  // between regenerations and defeated the "regenerate and diff" reproducibility check.
  const NOTARY_SEED = Buffer.alloc(32, 0x4e); // 'N'
  const { signer: notary, publicKey: notaryPub } = ed25519FromSeed(NOTARY_SEED, 'did:nxid:00e8b10f-4bb5-5c10-878e-3e55bc3a9529#key-1');
  dep.resolver.registerKey('did:nxid:00e8b10f-4bb5-5c10-878e-3e55bc3a9529', 'did:nxid:00e8b10f-4bb5-5c10-878e-3e55bc3a9529#key-1', notaryPub, 'EdDSA');

  const seg = await dep.log.all();
  const entry = seg.find((e) => e.attId === attestation.id)!;
  const publisher: AnchorPublisher = new SignedAnchorPublisher(notary);
  const res = await anchorBatch([entry], publisher);

  const receipt: Attestation = JSON.parse(JSON.stringify(attestation));
  receipt.proof.anchor = res.proofs.get(entry.entryHash)!;
  const inclusion = receipt.proof.anchor.inclusion;
  const decoded = decodeInclusion(inclusion);

  return {
    receipt,
    leaf: entry.entryHash,
    root: res.root,
    proof: decoded.proof,
    inclusion,
    txRef: res.receipt.txRef,
    network: publisher.network,
    context: {
      didDocs: dep.resolver.snapshot(),
      grants: await dep.grants.snapshot(),
      logSegment: seg,
    },
    notaryPublicKey: notaryPub,
  };
}

/**
 * The bundle must regenerate byte-for-byte from the same source, so this is never
 * wall-clock "now". In order of preference:
 *   1. SOURCE_DATE_EPOCH  - the reproducible-builds convention, for an explicit pin
 *   2. the HEAD commit time - the honest "when was this evidence's input fixed"
 *   3. the fixed demo instant - last resort outside a git checkout
 * A third party re-running `npm run gen:evidence` gets an identical file, which is
 * what lets CI assert reproducibility by diffing rather than by trusting us.
 */
function generatedAt(): string {
  const raw = process.env.SOURCE_DATE_EPOCH;
  if (raw !== undefined && raw.trim() !== '') {
    const secs = Number(raw);
    if (!Number.isFinite(secs)) throw new Error(`SOURCE_DATE_EPOCH is not a number: ${raw}`);
    return new Date(secs * 1000).toISOString();
  }
  try {
    const secs = Number(execSync('git log -1 --format=%ct', { cwd: ROOT }).toString().trim());
    if (Number.isFinite(secs) && secs > 0) return new Date(secs * 1000).toISOString();
  } catch { /* not a git checkout */ }
  return new Date(DEMO_AT_MS).toISOString();
}

export function buildEvidenceBundle(parts: {
  commit: string;
  /** the anchoring contract's source, when the witness is a contract. */
  compactPath?: string;
  compactSha?: string;
  network: string;
  address?: string;
  deploy?: { txId: string; blockHeight: number };
  receipt: Attestation;
  leaf: string;
  root: string;
  proof: MerkleProof;
  inclusion: string;
  txId?: string;
  blockHeight?: number;
}): EvidenceBundle {
  return {
    schema: EVIDENCE_SCHEMA,
    source: { commit: parts.commit, repo: 'nexifuse-sdk', generatedAt: generatedAt() },
    contract: {
      network: parts.network,
      ...(parts.address ? { address: parts.address } : {}),
      ...(parts.compactPath && parts.compactSha ? { compactSource: { path: parts.compactPath, sha256: parts.compactSha } } : {}),
      ...(parts.deploy ? { deploy: parts.deploy } : {}),
    },
    receipt: parts.receipt,
    merkle: { algorithm: 'sha256', leaf: parts.leaf, root: parts.root, proof: parts.proof },
    anchor: {
      network: parts.network,
      root: parts.root,
      inclusion: parts.inclusion,
      ...(parts.txId ? { txId: parts.txId } : {}),
      ...(parts.blockHeight !== undefined ? { blockHeight: parts.blockHeight } : {}),
    },
  };
}

export { sha256OfText, EVIDENCE_SCHEMA };
