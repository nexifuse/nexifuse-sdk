import crypto from 'node:crypto';

/**
 * Opaque / pairwise identifiers + keyed commitments (production hardening).
 *
 * Problem: putting a raw patient/resource id - or even a bare sha256 of one - into a
 * receipt or an index leaks metadata. A bare hash is DICTIONARY-attackable (the space
 * of MRNs / draw ids is small, so an attacker precomputes hashes and reverses them),
 * and the SAME hash across relying parties lets them CORRELATE a patient between orgs.
 *
 * Fix:
 *  - pairwisePseudonym: a keyed HMAC that is stable for a given (id, relyingParty) but
 *    unlinkable across relying parties and non-invertible without the secret. This is
 *    the "opaque/pairwise" identifier.
 *  - keyedCommitment: an HMAC commitment that hides the value (not dictionary-attackable
 *    without the key) yet can be re-checked by a holder of the key + value.
 *
 * The secret/key never leaves the operator; it is supplied by the caller (e.g. from
 * Vault), never stored in the receipt.
 */

function hmac(keyMaterial: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', keyMaterial).update(data, 'utf8').digest();
}

/**
 * A stable, opaque, per-relying-party pseudonym for an identifier.
 * Same (identifier, relyingParty, secret) -> same value; different relyingParty ->
 * uncorrelatable value. Returns "pp:<64 hex>".
 */
export function pairwisePseudonym(identifier: string | number, relyingParty: string, secret: Buffer | string): string {
  if (!relyingParty) throw new Error('relyingParty is required for a pairwise pseudonym');
  // Domain-separate the two inputs so ("ab","c") and ("a","bc") cannot collide.
  const material = `pairwise\x1f${relyingParty}\x1f${String(identifier)}`;
  return 'pp:' + hmac(secret, material).toString('hex');
}

/**
 * A keyed commitment to a value: hides it, but a holder of (key, value) can verify.
 * Use instead of a bare hash whenever the value space is guessable. Returns "kc:<64 hex>".
 */
export function keyedCommitment(value: string | number, key: Buffer | string): string {
  return 'kc:' + hmac(key, `commit\x1f${String(value)}`).toString('hex');
}

/** Constant-time check that `commitment` commits to `value` under `key`. */
export function verifyCommitment(commitment: string, value: string | number, key: Buffer | string): boolean {
  const expected = keyedCommitment(value, key);
  const a = Buffer.from(commitment);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
