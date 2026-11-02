/**
 * Opaque/pairwise identifiers + keyed commitments (production hardening):
 * non-invertible without the secret, stable per relying party, uncorrelatable across
 * relying parties, and not dictionary-attackable like a bare hash.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pairwisePseudonym, keyedCommitment, verifyCommitment } from '../src/index.js';

const SECRET = Buffer.from('operator-secret-from-vault-................'.slice(0, 32));

test('pairwise pseudonym is stable for the same (id, relying party)', () => {
  const a = pairwisePseudonym(1423, 'org.hospital-a', SECRET);
  const b = pairwisePseudonym(1423, 'org.hospital-a', SECRET);
  assert.equal(a, b);
  assert.match(a, /^pp:[0-9a-f]{64}$/);
});

test('pairwise pseudonym is UNCORRELATABLE across relying parties', () => {
  const a = pairwisePseudonym(1423, 'org.hospital-a', SECRET);
  const b = pairwisePseudonym(1423, 'org.hospital-b', SECRET);
  assert.notEqual(a, b, 'same patient must look different to different orgs');
});

test('pairwise pseudonym requires the secret (not a bare hash)', () => {
  const withSecret = pairwisePseudonym(1423, 'org.a', SECRET);
  const withOther = pairwisePseudonym(1423, 'org.a', Buffer.from('a-different-secret-key-.........'.slice(0, 32)));
  assert.notEqual(withSecret, withOther);
});

test('pairwise inputs are domain-separated (no collision from concatenation)', () => {
  // ("ab","c") and ("a","bc") must not collide.
  const x = pairwisePseudonym('c', 'ab', SECRET);
  const y = pairwisePseudonym('bc', 'a', SECRET);
  assert.notEqual(x, y);
});

test('keyed commitment hides the value but verifies with the key', () => {
  const c = keyedCommitment('MRN-000123', SECRET);
  assert.match(c, /^kc:[0-9a-f]{64}$/);
  assert.equal(verifyCommitment(c, 'MRN-000123', SECRET), true);
  assert.equal(verifyCommitment(c, 'MRN-000124', SECRET), false, 'wrong value must not verify');
  assert.equal(verifyCommitment(c, 'MRN-000123', Buffer.from('x'.repeat(32))), false, 'wrong key must not verify');
});
