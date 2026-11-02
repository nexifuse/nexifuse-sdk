import crypto from 'node:crypto';
import { canonicalBytes } from './canonical.js';

/** Lowercase hex SHA-256 of raw bytes/string. */
export function sha256Hex(input: Buffer | string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/** "sha256:<64 hex>" reference over raw bytes/string. */
export function sha256Ref(input: Buffer | string): string {
  return 'sha256:' + sha256Hex(input);
}

/** "sha256:<64 hex>" reference over the canonical form of a value. */
export function hashRefOf(value: unknown): string {
  return sha256Ref(canonicalBytes(value));
}

const HASH_REF = /^sha256:[0-9a-f]{64}$/;
/** True for a "sha256:<64 hex>" reference; the hex must be lowercase. */
export function isHashRef(s: unknown): s is string {
  return typeof s === 'string' && HASH_REF.test(s);
}

const COMMITMENT_REF = /^kc:[0-9a-f]{64}$/;
/** "kc:<64 hex>": a keyed (HMAC-SHA256) commitment. Not reversible without the key. */
export function isCommitmentRef(s: unknown): s is string {
  return typeof s === 'string' && COMMITMENT_REF.test(s);
}

/** What a receipt's `binding.inputsHash` may hold: a plain sha256 ref or a keyed commitment. */
export function isBindingRef(s: unknown): s is string {
  return isHashRef(s) || isCommitmentRef(s);
}
