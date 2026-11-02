import crypto from 'node:crypto';

/**
 * Minimal ULID generator (Crockford base32, 48-bit ms timestamp + 80-bit random).
 * Lexicographically sortable and monotonic-ish; good enough for attestation ids.
 * Zero deps. A `rng` and `time` may be injected for deterministic test vectors.
 */
const ENC = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32 (no I,L,O,U)

/**
 * Returns `bytes` random bytes. The default is `crypto.randomBytes`; inject `seededRng()` only
 * for test vectors.
 */
export type Rng = (bytes: number) => Uint8Array;

const defaultRng: Rng = (n) => crypto.randomBytes(n);

function encodeTime(ms: number): string {
  let out = '';
  for (let i = 9; i >= 0; i--) {
    out = ENC.charAt(ms % 32) + out;
    ms = Math.floor(ms / 32);
  }
  return out;
}

function encodeRandom(rng: Rng): string {
  const bytes = rng(10); // 80 bits
  // Pack 80 bits into 16 base32 chars.
  let bits = 0n;
  for (const b of bytes) bits = (bits << 8n) | BigInt(b);
  let out = '';
  for (let i = 0; i < 16; i++) {
    out = ENC.charAt(Number(bits & 31n)) + out;
    bits >>= 5n;
  }
  return out;
}

/**
 * A 26-character ULID: 10 Crockford base32 characters of millisecond timestamp, then 16 of
 * randomness. `time` (ms since the epoch) and `rng` may be injected for deterministic vectors.
 */
export function ulid(opts?: { time?: number; rng?: Rng }): string {
  const time = opts?.time ?? Date.now();
  const rng = opts?.rng ?? defaultRng;
  return encodeTime(time) + encodeRandom(rng);
}

/** Attestation id with the conventional prefix. */
export function attId(opts?: { time?: number; rng?: Rng }): string {
  return 'att_' + ulid(opts);
}

/**
 * Deterministic RNG (xorshift128+ over a string seed) - ONLY for generating
 * reproducible golden test vectors. Never use for production randomness.
 */
export function seededRng(seed: string): Rng {
  let s0 = 0x9e3779b9 ^ hashSeed(seed, 0);
  let s1 = 0x243f6a88 ^ hashSeed(seed, 1);
  const next = () => {
    s1 ^= s1 << 13; s1 ^= s1 >>> 17; s1 ^= s1 << 5;
    s0 = (s0 + s1) | 0;
    return s0 >>> 0;
  };
  return (n: number) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = next() & 0xff;
    return out;
  };
}

function hashSeed(seed: string, salt: number): number {
  let h = 2166136261 ^ salt;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}
