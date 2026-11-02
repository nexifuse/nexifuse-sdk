import { type Attestation } from '../schema/attestation.js';
import { verifyInclusion, type MerkleProof } from '../anchor/merkle.js';
import { verifyAnchorStructure, type AnchorVerifier } from '../anchor/anchor.js';
import { verify, type Verdict, type VerificationContext } from '../attest/verify.js';
import { sha256Hex } from '../crypto/hash.js';

/**
 * reproducible mainnet evidence bundle.
 *
 * A single machine-readable artifact that lets a THIRD PARTY, with no access to the
 * hospital and no trust in NexiFuse, reproduce the demo: take a committed receipt,
 * recompute its Merkle root, confirm that root is anchored at the external witness
 * (Midnight mainnet, or a signed notary), and tie it back to the exact contract
 * source and the source commit that produced it.
 *
 * The bundle carries NO PHI - only the same PHI-blind receipt the verifier already
 * accepts, plus hashes and public transaction references.
 */
export const EVIDENCE_SCHEMA = 'nexifuse.evidence/v1' as const;

/** A file named by its repo-relative path, with the SHA-256 of its bytes. */
export interface FileChecksum {
  /** repo-relative path to the artifact. */
  path: string;
  /** "sha256:<64 hex>" over the file bytes. */
  sha256: string;
}

/**
 * The anchoring contract a bundle ties back to: the witness network, the checksum of its Compact
 * source, and its address and deployment transaction when it is on a chain.
 */
export interface ContractManifest {
  /** witness network the root is anchored to, e.g. "midnight" | "signed-notary". */
  network: string;
  /** deployed contract address (the anchor contract), when on a chain. */
  address?: string;
  /**
   * the Compact source of the anchoring contract + its checksum. Absent for a witness
   * with no contract behind it (e.g. "signed-notary").
   */
  compactSource?: FileChecksum;
  /** the compiled artifact checksum (e.g. the compiled contract / keys), if published. */
  compiledArtifact?: FileChecksum;
  /** the deployment transaction that put the contract on chain. */
  deploy?: { txId: string; blockHeight: number };
}

/**
 * Where a bundle's Merkle root is anchored: the witness network, the root, the receipt's inclusion
 * handle, and the anchoring transaction when known.
 */
export interface AnchorEvidence {
  network: string;
  /** "sha256:<64 hex>" batched Merkle root. */
  root: string;
  /** the inclusion handle from the attestation's AnchorProof (proof path + witness ref). */
  inclusion: string;
  /** the anchoring transaction id (Midnight tx) or notary reference. */
  txId?: string;
  blockHeight?: number | undefined;
  confirmations?: number;
}

/**
 * Evidence for one receipt, checked by `verifyEvidenceBundle`: the receipt, a Merkle proof from
 * its log `entryHash` to the batch root, evidence that the root is anchored, and the contract and
 * source commit behind it. Like the receipt it holds no PHI, only identifiers, hashes and
 * transaction references.
 */
export interface EvidenceBundle {
  schema: typeof EVIDENCE_SCHEMA;
  /** commit SHA of the source tree that produced this bundle. */
  source: { commit: string; repo?: string; generatedAt?: string };
  contract: ContractManifest;
  /** the PHI-blind receipt under evidence. */
  receipt: Attestation;
  merkle: {
    algorithm: 'sha256';
    /** the leaf = the receipt's log entryHash. */
    leaf: string;
    root: string;
    proof: MerkleProof;
  };
  anchor: AnchorEvidence;
}

/** One named check in a `BundleVerdict` (e.g. `merkle-inclusion`), with an optional `reason`. */
export interface BundleCheck {
  name: string;
  ok: boolean;
  reason?: string | undefined;
}

/**
 * Result of `verifyEvidenceBundle`: `ok` is true only if every check passed. `receiptVerdict` is
 * absent when the bundle fails the schema check, which stops verification early.
 */
export interface BundleVerdict {
  ok: boolean;
  checks: BundleCheck[];
  /** the underlying receipt verdict (structural/consent/policy/etc). */
  receiptVerdict?: Verdict;
}

/**
 * Options for `verifyEvidenceBundle`. `confirmOnChain` takes precedence over `anchorVerifier`; with
 * neither, the anchor check fails unless `requireConfirmedAnchor` is false.
 */
export interface BundleVerifyOptions {
  /** context to verify the underlying receipt (resolver required for the signature). */
  receiptCtx: VerificationContext;
  /** confirm the batched root is anchored at the external witness. */
  anchorVerifier?: AnchorVerifier;
  /**
   * confirm an on-chain anchor by reading it back from the witness (free, no wallet).
   * Given (network, root) returns {anchored, blockHeight?, confirmations?}. Use this for
   * a real Midnight anchor; omit for a signed-notary bundle (use anchorVerifier instead).
   */
  confirmOnChain?: (network: string, root: string) => Promise<{ anchored: boolean; blockHeight?: number | undefined; confirmations?: number | undefined }>;
  /**
   * recompute a file checksum from disk to prove the committed source matches the
   * manifest. Given a repo-relative path returns "sha256:<hex>", or null if unreadable.
   * Omit to skip on-disk re-hashing (the manifest checksums are still self-consistent).
   */
  readFileSha256?: (path: string) => Promise<string | null>;
  /** if true (default), strict anchoring: an unconfirmed anchor fails the bundle. */
  requireConfirmedAnchor?: boolean;
}

const hashRef = (s: string) => (s.startsWith('sha256:') ? s : `sha256:${s}`);

/**
 * Independently verify an evidence bundle. Deterministic; the only external calls are
 * the optional anchor confirmation and file re-hashing. Fails closed.
 */
export async function verifyEvidenceBundle(bundle: EvidenceBundle, opts: BundleVerifyOptions): Promise<BundleVerdict> {
  const checks: BundleCheck[] = [];
  const add = (name: string, ok: boolean, reason?: string) => checks.push({ name, ok, reason });

  // 0. shape
  if (bundle.schema !== EVIDENCE_SCHEMA) {
    add('schema', false, `expected ${EVIDENCE_SCHEMA}`);
    return { ok: false, checks };
  }
  add('schema', true);

  // 1. the leaf really is this receipt's entry hash
  const entryHash = bundle.receipt.proof?.log?.entryHash;
  const leafOk = !!entryHash && entryHash === bundle.merkle.leaf && bundle.merkle.proof.leaf === bundle.merkle.leaf;
  add('leaf-binds-receipt', leafOk, leafOk ? undefined : 'merkle leaf does not equal the receipt entryHash');

  // 2. Merkle inclusion: leaf -> root
  const inclOk = leafOk && verifyInclusion(bundle.merkle.proof, bundle.merkle.root);
  add('merkle-inclusion', inclOk, inclOk ? undefined : 'inclusion proof does not reconstruct the root');

  // 3. the anchor evidence is over the SAME root
  const rootMatch = hashRef(bundle.anchor.root) === hashRef(bundle.merkle.root);
  add('anchor-root-matches', rootMatch, rootMatch ? undefined : 'anchor root differs from the merkle root');

  // 4. the receipt's own anchor proof is structurally valid against that root
  if (bundle.receipt.proof.anchor) {
    const struct = verifyAnchorStructure(entryHash, bundle.receipt.proof.anchor);
    add('receipt-anchor-structure', struct.ok, struct.reason);
  }

  // 5. external confirmation the root is really anchored (on-chain read-back or notary)
  const strict = opts.requireConfirmedAnchor !== false;
  if (opts.confirmOnChain) {
    const conf = await opts.confirmOnChain(bundle.anchor.network, bundle.merkle.root);
    add('anchor-confirmed', conf.anchored, conf.anchored ? undefined : 'root not found at the on-chain witness');
  } else if (opts.anchorVerifier) {
    const notarized = await opts.anchorVerifier.isNotarized(bundle.anchor.network, bundle.anchor.root, bundle.anchor.inclusion);
    add('anchor-confirmed', notarized, notarized ? undefined : 'root not confirmed by the notary witness');
  } else if (strict) {
    add('anchor-confirmed', false, 'no confirmer provided and strict confirmation is required');
  } else {
    add('anchor-confirmed', true, 'anchor confirmation skipped (non-strict)');
  }

  // 6. the committed contract source matches the manifest checksum (provenance)
  //    asking for this check against a bundle that names no source fails closed.
  if (opts.readFileSha256) {
    const src = bundle.contract.compactSource;
    if (!src) {
      add('contract-source-checksum', false, 'bundle names no contract source');
    } else {
      const want = hashRef(src.sha256);
      const got = await opts.readFileSha256(src.path);
      add('contract-source-checksum', got !== null && hashRef(got) === want,
        got === null ? `cannot read ${src.path}` : (hashRef(got) === want ? undefined : 'contract source checksum mismatch'));
    }
  }

  // 7. the receipt itself verifies (signature, consent, policy, ...)
  const receiptVerdict = await verify(bundle.receipt, opts.receiptCtx);
  add('receipt-verdict', receiptVerdict.ok, receiptVerdict.ok ? undefined : receiptVerdict.reasons.join('; '));

  const ok = checks.every((c) => c.ok);
  return { ok, checks, receiptVerdict };
}

/** Compute "sha256:<hex>" over UTF-8 bytes (for manifest checksums of text sources). */
export function sha256OfText(text: string): string {
  return `sha256:${sha256Hex(Buffer.from(text, 'utf8'))}`;
}
