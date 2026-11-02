/**
 * Root-reference normalisation.
 *
 * The codebase carries a Merkle root in two forms: bare hex inside the anchoring
 * path, and the canonical "sha256:<hex>" reference in an attestation or evidence
 * bundle. A witness lookup that understands only one of them produces a FALSE
 * NEGATIVE - "root not found on chain" for a root that is on chain - which is
 * exactly what once broke verification against a real mainnet anchor.
 *
 * The bug lived in an integration layer outside the SDK, so this pins the
 * invariant the fix relies on: the two forms denote the same 32-byte value and
 * anything that compares them must normalise first.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildMerkle, verifyInclusion } from '../src/index.js';

/** The normalisation every witness lookup must apply before comparing. */
const needleOf = (root: string): string =>
  root.replace(/^sha256:/i, '').replace(/^0x/i, '').toLowerCase();

const HEX = 'a'.repeat(64);

test('all three spellings of a root normalise to the same needle', () => {
  assert.equal(needleOf(`sha256:${HEX}`), HEX);
  assert.equal(needleOf(`0x${HEX}`), HEX);
  assert.equal(needleOf(HEX), HEX);
  assert.equal(needleOf(`SHA256:${HEX.toUpperCase()}`), HEX);
});

test('a raw hex needle is what appears in serialised on-chain state', () => {
  // The contract stores the raw 32 bytes, so the prefixed form can never match a
  // hex-serialised ledger state by substring search.
  const state = `0000deadbeef${HEX}cafe0000`;
  assert.ok(state.includes(needleOf(`sha256:${HEX}`)), 'normalised needle must be findable');
  assert.ok(!state.includes(`sha256:${HEX}`), 'the prefixed form is NOT present in chain state');
});

test('buildMerkle emits the canonical prefixed form', () => {
  const t = buildMerkle(['sha256:' + '1'.repeat(64)]);
  assert.match(t.root, /^sha256:[0-9a-f]{64}$/, 'roots are stored prefixed');
  assert.match(needleOf(t.root), /^[0-9a-f]{64}$/, 'and normalise to bare hex');
});

test('normalisation does not change which root a proof belongs to', () => {
  const leaves = Array.from({ length: 5 }, (_, i) => `sha256:${String(i).padStart(64, '0')}`);
  const t = buildMerkle(leaves);
  assert.ok(verifyInclusion(t.proofFor(2), t.root));
  // A different root must still be rejected after normalisation.
  const other = buildMerkle(leaves.slice(0, 4));
  assert.equal(needleOf(t.root) === needleOf(other.root), false);
});

test('a value that is not a 32-byte root is rejected, not silently searched', () => {
  // Guards against a short or empty needle matching by accident: `includes('')` is
  // always true, which would make every lookup report "anchored".
  for (const bad of ['', 'sha256:', '0x', 'sha256:zz', 'not-a-root']) {
    assert.equal(/^[0-9a-f]{64}$/.test(needleOf(bad)), false, `${bad} must not pass as a root`);
  }
  assert.ok('any state at all'.includes(''), 'an empty needle would match anything - hence the guard');
});
