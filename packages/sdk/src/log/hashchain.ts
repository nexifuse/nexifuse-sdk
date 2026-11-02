import { sha256Ref } from '../crypto/hash.js';
import { canonicalize } from '../crypto/canonical.js';

/**
 * Append-only hash-chained log (à la Certificate Transparency). Each entry
 * commits to the previous entry's hash, so any retroactive edit, deletion, or
 * reordering breaks the chain and is detectable OFFLINE with no chain/network.
 * This is the PRIMARY tamper-evidence mechanism - the on-chain anchor is opt-in.
 */

export const GENESIS_PREV = 'sha256:' + '0'.repeat(64);

/** The signed-over body of a log entry (everything except its own entryHash). */
export interface LogEntryBody {
  logId: string;
  seq: number;
  prevHash: string;
  attId: string;
  /** "sha256:.." of canonical(attestation core). */
  coreHash: string;
  /** the actor's compact JWS over the core. */
  actorSig: string;
}

/** One entry of the hash-chained log: its body plus `entryHash`, which the next entry's `prevHash` repeats. */
export interface LogEntry extends LogEntryBody {
  /** "sha256:.." over canonical(body). */
  entryHash: string;
}

/** Deterministic entry hash: sha256 over the canonical body. */
export function computeEntryHash(body: LogEntryBody): string {
  return sha256Ref(canonicalize(body));
}

/** Adds `entryHash` to `body`; does not check that the entry chains onto anything. */
export function makeEntry(body: LogEntryBody): LogEntry {
  return { ...body, entryHash: computeEntryHash(body) };
}

/** Does `entry` correctly chain onto `prev` (or genesis if prev is null)? */
export function linkOk(prev: LogEntry | null, entry: LogEntry): { ok: boolean; reason?: string } {
  const expectedPrev = prev ? prev.entryHash : GENESIS_PREV;
  if (entry.prevHash !== expectedPrev) {
    return { ok: false, reason: `prevHash mismatch: expected ${expectedPrev}, got ${entry.prevHash}` };
  }
  const expectedSeq = prev ? prev.seq + 1 : 0;
  if (entry.seq !== expectedSeq) {
    return { ok: false, reason: `seq mismatch: expected ${expectedSeq}, got ${entry.seq}` };
  }
  const recomputed = computeEntryHash({
    logId: entry.logId, seq: entry.seq, prevHash: entry.prevHash,
    attId: entry.attId, coreHash: entry.coreHash, actorSig: entry.actorSig,
  });
  if (recomputed !== entry.entryHash) {
    return { ok: false, reason: `entryHash mismatch: recomputed ${recomputed}` };
  }
  return { ok: true };
}

/** Walk a contiguous list of entries and verify the whole chain. */
export function verifyChain(entries: LogEntry[]): { ok: boolean; brokenAt?: number | undefined; reason?: string | undefined } {
  let prev: LogEntry | null = null;
  for (const e of entries) {
    const r = linkOk(prev, e);
    if (!r.ok) return { ok: false, brokenAt: e.seq, reason: r.reason };
    prev = e;
  }
  return { ok: true };
}
