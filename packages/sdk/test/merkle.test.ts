/**
 * Merkle batching is what makes one chain write cover many receipts, so a hole here
 * is an anchor-forgery hole: a proof that reconstructs the anchored root for a leaf
 * that was never in the batch. These tests drive the branches the happy path never
 * reaches — odd-sized levels (lone-node promotion), boundary indices, and every way
 * a proof can be tampered with.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildMerkle, verifyInclusion, type MerkleProof } from '../src/index.js';

const leaf = (i: number) => `sha256:${String(i).padStart(64, '0')}`;
const leaves = (n: number) => Array.from({ length: n }, (_, i) => leaf(i));

test('a tree over zero leaves is refused', () => {
  assert.throws(() => buildMerkle([]), /zero leaves/);
});

test('proofFor rejects out-of-range indices', () => {
  const t = buildMerkle(leaves(4));
  for (const bad of [-1, 4, 99]) {
    assert.throws(() => t.proofFor(bad), /out of range/, `index ${bad} must be refused`);
  }
});

test('a single-leaf tree proves its only leaf with an empty path', () => {
  const t = buildMerkle(leaves(1));
  const p = t.proofFor(0);
  assert.equal(t.size, 1);
  assert.deepEqual(p.steps, [], 'a lone leaf needs no sibling');
  assert.ok(verifyInclusion(p, t.root));
});

// Odd sizes exercise lone-node promotion; powers of two exercise the balanced path.
for (const n of [1, 2, 3, 4, 5, 7, 8, 9, 16, 33]) {
  test(`every leaf of a ${n}-leaf tree proves inclusion`, () => {
    const t = buildMerkle(leaves(n));
    assert.equal(t.size, n);
    assert.match(t.root, /^sha256:[0-9a-f]{64}$/);
    for (let i = 0; i < n; i++) {
      assert.ok(verifyInclusion(t.proofFor(i), t.root), `leaf ${i} of ${n} must verify`);
    }
  });
}

test('a proof never verifies against a different root', () => {
  const t = buildMerkle(leaves(8));
  const other = buildMerkle(leaves(8).map((l) => l.replace('sha256:0', 'sha256:1')));
  assert.equal(verifyInclusion(t.proofFor(3), other.root), false);
  assert.equal(verifyInclusion(t.proofFor(3), `sha256:${'f'.repeat(64)}`), false);
});

test('a leaf that was never batched cannot be substituted into a valid path', () => {
  const t = buildMerkle(leaves(8));
  const p: MerkleProof = { ...t.proofFor(3), leaf: leaf(999) };
  assert.equal(verifyInclusion(p, t.root), false);
});

test('flipping a step side breaks reconstruction', () => {
  const t = buildMerkle(leaves(8));
  const p = t.proofFor(3);
  const flipped: MerkleProof = {
    ...p,
    steps: p.steps.map((s, i) => (i === 0 ? { ...s, side: s.side === 'L' ? 'R' : 'L' } : s)),
  };
  assert.equal(verifyInclusion(flipped, t.root), false);
});

test('altering a sibling hash breaks reconstruction', () => {
  const t = buildMerkle(leaves(8));
  const p = t.proofFor(5);
  const tampered: MerkleProof = {
    ...p,
    steps: p.steps.map((s, i) => (i === 0 ? { ...s, hash: 'a'.repeat(64) } : s)),
  };
  assert.equal(verifyInclusion(tampered, t.root), false);
});

test('dropping or appending a step breaks reconstruction', () => {
  const t = buildMerkle(leaves(8));
  const p = t.proofFor(2);
  assert.equal(verifyInclusion({ ...p, steps: p.steps.slice(1) }, t.root), false);
  assert.equal(
    verifyInclusion({ ...p, steps: [...p.steps, { hash: 'b'.repeat(64), side: 'R' }] }, t.root),
    false,
  );
});

test("one leaf's proof does not verify another leaf", () => {
  const t = buildMerkle(leaves(8));
  const p = t.proofFor(1);
  assert.equal(verifyInclusion({ ...p, leaf: leaf(2) }, t.root), false);
});

test('leaf and node hashing are domain-separated (second-preimage resistance)', () => {
  // Two leaves whose data is the concatenation an attacker would need to forge an
  // internal node must not collide with that node: RFC 6962 prefixes 0x00 / 0x01.
  const two = buildMerkle([leaf(0), leaf(1)]);
  const one = buildMerkle([leaf(0) + leaf(1)]);
  assert.notEqual(two.root, one.root);
});

test('identical leaf sets give identical roots; any change moves the root', () => {
  assert.equal(buildMerkle(leaves(6)).root, buildMerkle(leaves(6)).root);
  assert.notEqual(buildMerkle(leaves(6)).root, buildMerkle(leaves(7)).root);
  const reordered = leaves(6);
  [reordered[0], reordered[1]] = [reordered[1]!, reordered[0]!];
  assert.notEqual(buildMerkle(leaves(6)).root, buildMerkle(reordered).root, 'order must matter');
});
