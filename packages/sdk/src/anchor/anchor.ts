import type { LogEntry } from '../log/hashchain.js';
import type { AnchorProof } from '../schema/attestation.js';
import { buildMerkle, verifyInclusion, type MerkleProof } from './merkle.js';
import { b64url, b64urlDecode, decodeCompact, verifyCompact } from '../crypto/jws.js';
import type { Signer } from '../crypto/signer.js';
import type { DidResolver } from '../identity/did.js';

/**
 * Optional, opt-in, OFF the hot path. A background job batches many log entries,
 * builds one Merkle root, and notarizes that single root to an external witness
 * (Midnight, or an RFC 3161 TSA). This is what lets an outside party verify
 * immutability "without trusting the hospital's log" - §2.3. Per-access anchoring
 * is deliberately NOT supported: it would couple data access to chain liveness,
 * leak access-pattern metadata, and cost a fee per read.
 */

export interface AnchorReceipt {
  /** opaque reference to the on-chain/TSA notarization of the root. */
  txRef: string;
}

/**
 * A witness that notarizes batched Merkle roots. `network` names it and is recorded in every
 * `AnchorProof` that `anchorBatch` produces.
 */
export interface AnchorPublisher {
  readonly network: string;
  /** Publish a single Merkle root to the witness, returning a notarization ref. */
  publish(root: string): Promise<AnchorReceipt>;
}

/** No-op publisher - records the root locally; useful for tests and air-gapped sites. */
export class NoopAnchorPublisher implements AnchorPublisher {
  readonly network: string;
  #published = new Map<string, AnchorReceipt>();
  constructor(network = 'local') {
    this.network = network;
  }
  async publish(root: string): Promise<AnchorReceipt> {
    const receipt = { txRef: `${this.network}:noop:${root.slice(7, 23)}` };
    this.#published.set(root, receipt);
    return receipt;
  }
  knows(root: string): boolean {
    return this.#published.has(root);
  }
}

/**
 * MidnightAnchorPublisher - seam for the real integration. It posts ONLY the
 * Merkle root (32 bytes), never any per-entry data, to a notarizing circuit. The
 * actual Midnight call is delegated so this package stays free of the heavy
 * `@midnight-ntwrk` runtime; the application supplies the real `submit`.
 */
export class MidnightAnchorPublisher implements AnchorPublisher {
  readonly network = 'midnight';
  readonly #submit: (root: string) => Promise<string>;
  constructor(submit: (root: string) => Promise<string>) {
    this.#submit = submit;
  }
  async publish(root: string): Promise<AnchorReceipt> {
    const txRef = await this.#submit(root);
    return { txRef };
  }
}

/**
 * SignedAnchorPublisher - a notary WITNESS that needs no chain. The notary signs the
 * batched Merkle root (a compact JWS), giving the batch a verifiable, timestamped-by-
 * inclusion home that an outside party can check against the notary's public key. This
 * is the "another witness" §2.3 allows when an on-chain circuit is not available. Like
 * every anchor it carries only the root - no per-entry data, no PHI.
 */
export class SignedAnchorPublisher implements AnchorPublisher {
  readonly network = 'signed-notary';
  readonly #notary: Signer;
  constructor(notary: Signer) {
    this.#notary = notary;
  }
  async publish(root: string): Promise<AnchorReceipt> {
    // The notary signs the root itself; the JWS is carried as the txRef.
    const jws = await this.#notary.signPayload(Buffer.from(root, 'utf8'));
    return { txRef: jws };
  }
}

/** Encode an inclusion proof + notarization ref into the attestation's `inclusion` handle. */
function encodeInclusion(network: string, txRef: string, proof: MerkleProof): string {
  // base64url(JSON) - opaque and delimiter-safe (txRef may contain colons).
  return b64url(Buffer.from(JSON.stringify({ network, txRef, proof }), 'utf8'));
}

/**
 * Decodes an `AnchorProof.inclusion` handle (base64url JSON) into its network, notarization
 * `txRef` and Merkle proof. Throws if the decoded text is not JSON or lacks a string `network` or
 * a `proof`.
 */
export function decodeInclusion(inclusion: string): { network: string; txRef: string; proof: MerkleProof } {
  const obj = JSON.parse(b64urlDecode(inclusion).toString('utf8')) as { network: string; txRef: string; proof: MerkleProof };
  if (!obj || typeof obj.network !== 'string' || !obj.proof) throw new Error('malformed inclusion handle');
  return obj;
}

/**
 * What `anchorBatch` returns: the batch Merkle root (`sha256:<hex>`), the witness's receipt for it,
 * and one `AnchorProof` per entry.
 */
export interface BatchAnchorResult {
  root: string;
  receipt: AnchorReceipt;
  /** per-entry anchor proofs keyed by entryHash. */
  proofs: Map<string, AnchorProof>;
}

/**
 * Anchor a batch of log entries: build one Merkle root over their entryHashes,
 * notarize the root once, and produce a per-entry AnchorProof. Attach the proof
 * for an entry to its attestation's `proof.anchor` to make it externally
 * verifiable.
 */
export async function anchorBatch(entries: LogEntry[], publisher: AnchorPublisher): Promise<BatchAnchorResult> {
  const leaves = entries.map((e) => e.entryHash);
  const tree = buildMerkle(leaves);
  const receipt = await publisher.publish(tree.root);
  const proofs = new Map<string, AnchorProof>();
  entries.forEach((e, i) => {
    const proof = tree.proofFor(i);
    proofs.set(e.entryHash, {
      network: publisher.network,
      root: tree.root,
      inclusion: encodeInclusion(publisher.network, receipt.txRef, proof),
    });
  });
  return { root: tree.root, receipt, proofs };
}

/**
 * Structurally verify an anchor proof: the entry hash is included under the
 * claimed root. Whether that root was actually notarized is a separate, optional
 * check (an `AnchorVerifier` in the verification context).
 */
export function verifyAnchorStructure(entryHash: string, anchor: AnchorProof): { ok: boolean; reason?: string } {
  let decoded;
  try {
    decoded = decodeInclusion(anchor.inclusion);
  } catch (e) {
    return { ok: false, reason: `inclusion decode: ${(e as Error).message}` };
  }
  if (decoded.proof.leaf !== entryHash) {
    return { ok: false, reason: 'inclusion proof is for a different entry hash' };
  }
  if (!verifyInclusion(decoded.proof, anchor.root)) {
    return { ok: false, reason: 'merkle inclusion does not reconstruct the anchored root' };
  }
  return { ok: true };
}

/** Optional: confirm a root was actually notarized by the witness. */
export interface AnchorVerifier {
  /** returns true if `root` is known to be notarized on `network`. */
  isNotarized(network: string, root: string, txRef: string): Promise<boolean>;
}

/**
 * Verifier for SignedAnchorPublisher: confirms the batched root was signed by a trusted
 * notary. verify() passes the anchor's `inclusion` handle as the 3rd argument, which
 * carries the notary JWS as its txRef. Offline: needs only the notary's public key.
 * Optionally pin the accepted notary DIDs.
 */
export class SignedAnchorVerifier implements AnchorVerifier {
  readonly #resolver: DidResolver;
  readonly #trustedDids: Set<string> | undefined;
  constructor(resolver: DidResolver, trustedNotaryDids?: string[]) {
    this.#resolver = resolver;
    this.#trustedDids = trustedNotaryDids ? new Set(trustedNotaryDids) : undefined;
  }
  async isNotarized(network: string, root: string, inclusionOrTxRef: string): Promise<boolean> {
    if (network !== 'signed-notary') return false;
    // Accept either the raw JWS or the full inclusion handle (what verify() passes).
    let jws = inclusionOrTxRef;
    try {
      jws = decodeInclusion(inclusionOrTxRef).txRef;
    } catch {
      /* not an inclusion handle; treat as a raw JWS */
    }
    let parts;
    try {
      parts = decodeCompact(jws);
    } catch {
      return false;
    }
    // The signed payload must be exactly the root.
    if (!parts.payload.equals(Buffer.from(root, 'utf8'))) return false;
    const controller = parts.header.kid.includes('#') ? parts.header.kid.slice(0, parts.header.kid.indexOf('#')) : parts.header.kid;
    if (this.#trustedDids && !this.#trustedDids.has(controller)) return false;
    const key = await this.#resolver.resolveKey(parts.header.kid);
    if (!key) return false;
    return verifyCompact(jws, key).ok;
  }
}
