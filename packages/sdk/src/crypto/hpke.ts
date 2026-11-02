import crypto, { type KeyObject } from 'node:crypto';
import { xwingEncapsulate, xwingDecapsulate } from './xwing.js';
import { x25519, x25519PrivateKeyFromRaw, x25519PublicKeyFromRaw, x25519RawPublicKey } from './x25519.js';
import { aesGcmSeal, aesGcmOpen } from './aead.js';

export { x25519PrivateKeyFromRaw } from './x25519.js';

/**
 * HPKE (RFC 9180) for the suites NexiFuse uses to wrap content keys:
 *   - mode_base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
 *   - mode_base, X-Wing (0x647a, post-quantum hybrid), HKDF-SHA256, AES-256-GCM
 *
 * node:crypto has no HPKE, so this composes it from X25519, HMAC-SHA256 and AES-256-GCM,
 * following the RFC's pseudocode step for step (section references inline). Checked
 * against the RFC's test vector (vectors/hpke-rfc9180.json) and the HPKE-PQ X-Wing vector
 * (vectors/hpke-xwing.json). Scope is deliberately small: base mode only - no PSK, no
 * auth mode, no secret export API.
 */

const KEM_ID = 0x0020; // DHKEM(X25519, HKDF-SHA256)
const XWING_KEM_ID = 0x647a; // X-Wing (draft-connolly-cfrg-xwing-kem, draft-ietf-hpke-pq)
const KDF_ID = 0x0001; // HKDF-SHA256
const AEAD_ID = 0x0002; // AES-256-GCM
const N_SECRET = 32;
const N_ENC = 32;
const N_SK = 32;
const N_K = 32;
const N_N = 12;
const N_H = 32;
const N_T = 16;
const MODE_BASE = 0x00;
const EMPTY = Buffer.alloc(0);

function i2osp(n: number, w: number): Buffer {
  const b = Buffer.alloc(w);
  b.writeUIntBE(n, 0, w);
  return b;
}

const HPKE_V1 = Buffer.from('HPKE-v1', 'ascii');
const KEM_SUITE = Buffer.concat([Buffer.from('KEM', 'ascii'), i2osp(KEM_ID, 2)]);
/** suite_id for the key schedule: "HPKE" || kem_id || kdf_id || aead_id. */
export function hpkeSuiteId(kemId: number, aeadId: number = AEAD_ID): Buffer {
  return Buffer.concat([Buffer.from('HPKE', 'ascii'), i2osp(kemId, 2), i2osp(KDF_ID, 2), i2osp(aeadId, 2)]);
}
const HPKE_SUITE = hpkeSuiteId(KEM_ID);
const HPKE_SUITE_XWING = hpkeSuiteId(XWING_KEM_ID);

// ---- HKDF (RFC 5869) and the labeled variants (RFC 9180 §4) ----

function extract(salt: Buffer, ikm: Buffer): Buffer {
  return crypto.createHmac('sha256', salt).update(ikm).digest();
}

function expand(prk: Buffer, info: Buffer, length: number): Buffer {
  const blocks: Buffer[] = [];
  let t = EMPTY;
  for (let i = 1; blocks.length * N_H < length; i++) {
    t = crypto.createHmac('sha256', prk).update(Buffer.concat([t, info, Buffer.from([i])])).digest();
    blocks.push(t);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function labeledExtract(suite: Buffer, salt: Buffer, label: string, ikm: Buffer): Buffer {
  return extract(salt, Buffer.concat([HPKE_V1, suite, Buffer.from(label, 'ascii'), ikm]));
}

function labeledExpand(suite: Buffer, prk: Buffer, label: string, info: Buffer, length: number): Buffer {
  return expand(prk, Buffer.concat([i2osp(length, 2), HPKE_V1, suite, Buffer.from(label, 'ascii'), info]), length);
}

// ---- X25519 key handling ----

function assertX25519(key: KeyObject, role: string): void {
  if (key.asymmetricKeyType !== 'x25519') {
    throw new Error(`HPKE: ${role} must be an X25519 key, got ${key.asymmetricKeyType ?? 'unknown'}`);
  }
}


// ---- DHKEM (RFC 9180 §4.1, §7.1.3) ----

/** DeriveKeyPair(ikm) for X25519. */
export function deriveKeyPair(ikm: Buffer): KeyObject {
  const dkpPrk = labeledExtract(KEM_SUITE, EMPTY, 'dkp_prk', ikm);
  return x25519PrivateKeyFromRaw(labeledExpand(KEM_SUITE, dkpPrk, 'sk', EMPTY, N_SK));
}

function extractAndExpand(dhOut: Buffer, kemContext: Buffer): Buffer {
  const eaePrk = labeledExtract(KEM_SUITE, EMPTY, 'eae_prk', dhOut);
  return labeledExpand(KEM_SUITE, eaePrk, 'shared_secret', kemContext, N_SECRET);
}

function encap(pkR: KeyObject, skE: KeyObject): { sharedSecret: Buffer; enc: Buffer } {
  const enc = x25519RawPublicKey(skE);
  const kemContext = Buffer.concat([enc, x25519RawPublicKey(pkR)]);
  return { sharedSecret: extractAndExpand(x25519(skE, pkR), kemContext), enc };
}

function decap(enc: Buffer, skR: KeyObject): Buffer {
  if (enc.length !== N_ENC) throw new Error('HPKE: encapsulated key must be 32 bytes');
  const kemContext = Buffer.concat([enc, x25519RawPublicKey(skR)]);
  return extractAndExpand(x25519(skR, x25519PublicKeyFromRaw(enc)), kemContext);
}

// ---- key schedule and AEAD context (RFC 9180 §5.1, §5.2) ----

export interface HpkeContext {
  sharedSecret: Buffer;
  keyScheduleContext: Buffer;
  secret: Buffer;
  key: Buffer;
  baseNonce: Buffer;
  exporterSecret: Buffer;
}

/** KeySchedule for mode_base under `suite` (see hpkeSuiteId). */
export function keySchedule(suite: Buffer, sharedSecret: Buffer, info: Buffer): HpkeContext {
  const pskIdHash = labeledExtract(suite, EMPTY, 'psk_id_hash', EMPTY);
  const infoHash = labeledExtract(suite, EMPTY, 'info_hash', info);
  const keyScheduleContext = Buffer.concat([Buffer.from([MODE_BASE]), pskIdHash, infoHash]);
  const secret = labeledExtract(suite, sharedSecret, 'secret', EMPTY);
  return {
    sharedSecret,
    keyScheduleContext,
    secret,
    key: labeledExpand(suite, secret, 'key', keyScheduleContext, N_K),
    baseNonce: labeledExpand(suite, secret, 'base_nonce', keyScheduleContext, N_N),
    exporterSecret: labeledExpand(suite, secret, 'exp', keyScheduleContext, N_H),
  };
}

/** SetupBaseS. `skE` is for deterministic test vectors only; normally a fresh ephemeral key. */
export function setupBaseS(pkR: KeyObject, info: Buffer, skE?: KeyObject): { enc: Buffer; ctx: HpkeContext } {
  assertX25519(pkR, 'recipient public key');
  const eph = skE ?? crypto.generateKeyPairSync('x25519').privateKey;
  assertX25519(eph, 'ephemeral key');
  const { sharedSecret, enc } = encap(pkR, eph);
  return { enc, ctx: keySchedule(HPKE_SUITE, sharedSecret, info) };
}

/** SetupBaseR. */
export function setupBaseR(enc: Buffer, skR: KeyObject, info: Buffer): HpkeContext {
  assertX25519(skR, 'recipient private key');
  return keySchedule(HPKE_SUITE, decap(enc, skR), info);
}

function nonceFor(ctx: HpkeContext, seq: number): Buffer {
  if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('HPKE: sequence number must be a non-negative integer');
  const nonce = Buffer.from(ctx.baseNonce);
  const s = Buffer.alloc(N_N); // I2OSP(seq, Nn); seq fits the low 8 bytes
  s.writeBigUInt64BE(BigInt(seq), N_N - 8);
  for (let i = 0; i < N_N; i++) nonce[i]! ^= s[i]!;
  return nonce;
}

/** ContextS.Seal at sequence number `seq`: ciphertext || tag. */
export function sealWith(ctx: HpkeContext, seq: number, aad: Buffer, pt: Buffer): Buffer {
  const { ct, tag } = aesGcmSeal(ctx.key, nonceFor(ctx, seq), pt, aad);
  return Buffer.concat([ct, tag]);
}

/** ContextR.Open at sequence number `seq`. Throws on any authentication failure. */
export function openWith(ctx: HpkeContext, seq: number, aad: Buffer, ct: Buffer): Buffer {
  if (ct.length < N_T) throw new Error('HPKE: ciphertext shorter than the tag');
  const nonce = nonceFor(ctx, seq);
  try {
    return aesGcmOpen(ctx.key, nonce, ct.subarray(0, ct.length - N_T), ct.subarray(ct.length - N_T), aad);
  } catch {
    throw new Error('HPKE: decryption failed (wrong key, info, aad, or altered ciphertext)');
  }
}

/** Single-shot SealBase: returns the encapsulated key and the ciphertext. */
export function sealBase(pkR: KeyObject, info: Buffer, aad: Buffer, pt: Buffer): { enc: Buffer; ct: Buffer } {
  const { enc, ctx } = setupBaseS(pkR, info);
  return { enc, ct: sealWith(ctx, 0, aad, pt) };
}

/** Single-shot OpenBase. */
export function openBase(enc: Buffer, skR: KeyObject, info: Buffer, aad: Buffer, ct: Buffer): Buffer {
  return openWith(setupBaseR(enc, skR, info), 0, aad, ct);
}

// ---- X-Wing KEM (draft-connolly-cfrg-xwing-kem §5.6): Encap/Decap are X-Wing's own ----

/** SetupBaseS with the X-Wing KEM. `pkR` is the raw 1216-byte X-Wing public key. */
export function setupBaseSXWing(pkR: Buffer, info: Buffer): { enc: Buffer; ctx: HpkeContext } {
  const { sharedSecret, ciphertext } = xwingEncapsulate(pkR);
  return { enc: ciphertext, ctx: keySchedule(HPKE_SUITE_XWING, sharedSecret, info) };
}

/** SetupBaseR with the X-Wing KEM. `skR` is the 32-byte X-Wing private key. */
export function setupBaseRXWing(enc: Buffer, skR: Buffer, info: Buffer): HpkeContext {
  return keySchedule(HPKE_SUITE_XWING, xwingDecapsulate(enc, skR), info);
}

export function sealBaseXWing(pkR: Buffer, info: Buffer, aad: Buffer, pt: Buffer): { enc: Buffer; ct: Buffer } {
  const { enc, ctx } = setupBaseSXWing(pkR, info);
  return { enc, ct: sealWith(ctx, 0, aad, pt) };
}

export function openBaseXWing(enc: Buffer, skR: Buffer, info: Buffer, aad: Buffer, ct: Buffer): Buffer {
  return openWith(setupBaseRXWing(enc, skR, info), 0, aad, ct);
}

/** Sizes of the pieces a single-shot seal produces, for strict parsing by callers. */
export const HPKE_ENC_LEN = N_ENC;
export const HPKE_TAG_LEN = N_T;
export { XWING_CT_LEN as HPKE_XWING_ENC_LEN } from './xwing.js';
