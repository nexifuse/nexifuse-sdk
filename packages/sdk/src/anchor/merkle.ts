import crypto from 'node:crypto';

/**
 * RFC 6962-style Merkle tree used to batch many attestation entry-hashes under a
 * SINGLE root that can be notarized externally (one chain write per batch, not
 * per access - §2.3). Domain-separated leaf/node hashing prevents second-preimage
 * attacks.
 */
const LEAF = Buffer.from([0x00]);
const NODE = Buffer.from([0x01]);

function h(...bufs: Buffer[]): Buffer {
  const c = crypto.createHash('sha256');
  for (const b of bufs) c.update(b);
  return c.digest();
}

function leafHash(data: string): Buffer {
  return h(LEAF, Buffer.from(data, 'utf8'));
}

/** One sibling on the path from a leaf to the root; `side` is the side the sibling hash sits on. */
export interface MerkleProofStep {
  hash: string; // hex
  side: 'L' | 'R';
}
/**
 * Inclusion proof for one leaf: its `index`, the leaf string itself, and the sibling `steps` from
 * the leaf up to the root. Check it with `verifyInclusion`.
 */
export interface MerkleProof {
  index: number;
  leaf: string; // the leaf data (an entryHash "sha256:..")
  steps: MerkleProofStep[];
}

/**
 * A tree built by `buildMerkle`: its root, its leaf count (`size`), and `proofFor(index)`, which
 * throws if `index` is out of range.
 */
export interface MerkleTree {
  /** "sha256:<hex>" */
  root: string;
  size: number;
  proofFor(index: number): MerkleProof;
}

/**
 * Builds a SHA-256 Merkle tree over `leaves` in order. Each leaf string is hashed as UTF-8 behind a
 * 0x00 byte and each pair of nodes behind a 0x01 byte; a lone node at the end of a level is carried
 * up unchanged. The root is `sha256:<hex>`. Throws if `leaves` is empty.
 */
export function buildMerkle(leaves: string[]): MerkleTree {
  if (leaves.length === 0) throw new Error('cannot build a Merkle tree over zero leaves');
  // levels[0] = leaf hashes; build up. Odd nodes are promoted (carried) unchanged.
  let level = leaves.map(leafHash);
  const levels: Buffer[][] = [level];
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) next.push(h(NODE, level[i]!, level[i + 1]!));
      else next.push(level[i]!); // promote lone node
    }
    levels.push(next);
    level = next;
  }
  const root = 'sha256:' + levels[levels.length - 1]![0]!.toString('hex');

  return {
    root,
    size: leaves.length,
    proofFor(index: number): MerkleProof {
      if (index < 0 || index >= leaves.length) throw new Error('leaf index out of range');
      const steps: MerkleProofStep[] = [];
      let idx = index;
      for (let l = 0; l < levels.length - 1; l++) {
        const cur = levels[l]!;
        const isRight = idx % 2 === 1;
        const siblingIdx = isRight ? idx - 1 : idx + 1;
        if (siblingIdx < cur.length) {
          steps.push({ hash: cur[siblingIdx]!.toString('hex'), side: isRight ? 'L' : 'R' });
        }
        // if no sibling (promoted), no step at this level.
        idx = Math.floor(idx / 2);
      }
      return { index, leaf: leaves[index]!, steps };
    },
  };
}

/** Recompute the root from a leaf + proof and compare to `root`. */
export function verifyInclusion(proof: MerkleProof, root: string): boolean {
  let acc = leafHash(proof.leaf);
  for (const step of proof.steps) {
    const sib = Buffer.from(step.hash, 'hex');
    acc = step.side === 'L' ? h(NODE, sib, acc) : h(NODE, acc, sib);
  }
  return 'sha256:' + acc.toString('hex') === root;
}
