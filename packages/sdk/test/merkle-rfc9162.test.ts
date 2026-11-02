/**
 * The anchoring Merkle tree against the RFC 9162 (Certificate Transparency v2) reference
 * data from transparency-dev/merkle: the root of every tree of 1..8 leaves, and the
 * published inclusion proofs. The tree promotes a lone node level by level; that must give
 * the same roots as RFC 9162's split at the largest power of two, or anchored roots would
 * not be checkable by standard CT tooling.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildMerkle, verifyInclusion } from '../src/anchor/merkle.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const v = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', 'merkle-rfc9162.json'), 'utf8')) as {
  leaves: string[];
  roots: string[];
  inclusion: { leafIndex: number; treeSize: number; root: string; path: string[]; sides: ('L' | 'R')[] }[];
};

// The SDK's leaves are strings hashed as UTF-8. Every reference leaf is ASCII, so the
// string with those code points is exactly the reference bytes.
const leaves = v.leaves.map((h) => {
  const bytes = Buffer.from(h, 'hex');
  assert.ok(bytes.every((b) => b < 0x80));
  return bytes.toString('latin1');
});

test('RFC 9162: the root of every tree of 1..8 reference leaves', () => {
  assert.equal(v.roots.length, 8);
  for (let n = 1; n <= 8; n++) {
    assert.equal(buildMerkle(leaves.slice(0, n)).root, `sha256:${v.roots[n - 1]}`, `tree size ${n}`);
  }
});

test('RFC 9162: the published inclusion proofs, hash for hash', () => {
  assert.equal(v.inclusion.length, 5);
  for (const p of v.inclusion) {
    const tree = buildMerkle(leaves.slice(0, p.treeSize));
    const proof = tree.proofFor(p.leafIndex);
    const at = `leaf ${p.leafIndex} of ${p.treeSize}`;
    assert.deepEqual(proof.steps.map((s) => s.hash), p.path, at);
    assert.deepEqual(proof.steps.map((s) => s.side), p.sides, at);
    assert.ok(verifyInclusion(proof, `sha256:${p.root}`), at);
  }
});

test('RFC 9162: every leaf of every reference tree proves into its root, and no other leaf does', () => {
  for (let n = 1; n <= 8; n++) {
    const tree = buildMerkle(leaves.slice(0, n));
    for (let i = 0; i < n; i++) {
      const proof = tree.proofFor(i);
      assert.ok(verifyInclusion(proof, `sha256:${v.roots[n - 1]}`), `leaf ${i} of ${n}`);
      const other = leaves[(i + 1) % 8]!;
      assert.equal(verifyInclusion({ ...proof, leaf: other }, `sha256:${v.roots[n - 1]}`), false, `swapped leaf ${i} of ${n}`);
    }
  }
});
