import crypto, { type KeyObject } from 'node:crypto';
import { x25519, x25519PrivateKeyFromRaw, x25519PublicKeyFromRaw, x25519RawPublicKey, X25519_KEY_LEN } from './x25519.js';

/**
 * X-Wing (draft-connolly-cfrg-xwing-kem-11): a hybrid KEM combining ML-KEM-768 (FIPS 203)
 * with X25519. It stays secure while EITHER component holds, so a record wrapped to an
 * X-Wing key is protected against a future quantum attacker on X25519 and against a
 * flaw in the young ML-KEM, at the same time.
 *
 * ML-KEM comes from node:crypto (OpenSSL 3.5), available from Node.js 24.7. On older
 * runtimes every entry point throws a clear error instead of degrading silently; the
 * rest of the SDK is unaffected. Checked against the draft's test vectors
 * (vectors/xwing-draft11.json).
 *
 * Keys are fixed-length byte strings: the private key is a 32-byte seed, the public key
 * is pk_M (1184) || pk_X (32).
 */

export const XWING_SK_LEN = 32;
export const XWING_PK_LEN = 1216;
export const XWING_CT_LEN = 1120;
const MLKEM_PK_LEN = 1184;
const MLKEM_CT_LEN = 1088;
const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex'); // "\.//^\"

// PKCS#8 for an ML-KEM-768 private key in seed form (d || z), and SPKI for its public key.
const MLKEM768_SEED_PKCS8_PREFIX = Buffer.from('3054020100300b060960864801650304040204428040', 'hex');
const MLKEM768_SPKI_PREFIX = Buffer.from('308204b2300b0609608648016503040402038204a100', 'hex');

interface Kem {
  encapsulate(key: KeyObject): { sharedKey: Buffer; ciphertext: Buffer };
  decapsulate(key: KeyObject, ciphertext: Buffer): Buffer;
}
const kem = crypto as unknown as Partial<Kem>;

let supported: boolean | undefined;

/** Whether this runtime has native ML-KEM-768 (Node.js >= 24.7 with OpenSSL 3.5). */
export function xwingSupported(): boolean {
  if (supported === undefined) {
    try {
      const probe = crypto.createPrivateKey({ key: Buffer.concat([MLKEM768_SEED_PKCS8_PREFIX, Buffer.alloc(64)]), format: 'der', type: 'pkcs8' });
      supported = typeof kem.encapsulate === 'function' && typeof kem.decapsulate === 'function'
        && kem.encapsulate(crypto.createPublicKey(probe)).sharedKey.length === 32;
    } catch {
      supported = false;
    }
  }
  return supported;
}

function assertSupported(): void {
  if (!xwingSupported()) {
    throw new Error(`X-Wing needs native ML-KEM-768 (Node.js >= 24.7); this runtime is Node.js ${process.version}`);
  }
}

interface Expanded {
  skM: KeyObject;
  skX: KeyObject;
  pkM: Buffer;
  pkX: Buffer;
}

/** expandDecapsulationKey(sk) - §5.2. */
function expand(sk: Buffer): Expanded {
  if (sk.length !== XWING_SK_LEN) throw new Error('X-Wing: private key must be 32 bytes');
  const expanded = crypto.createHash('shake256', { outputLength: 96 }).update(sk).digest();
  const skM = crypto.createPrivateKey({
    key: Buffer.concat([MLKEM768_SEED_PKCS8_PREFIX, expanded.subarray(0, 64)]),
    format: 'der',
    type: 'pkcs8',
  });
  const pkM = crypto.createPublicKey(skM).export({ type: 'spki', format: 'der' }).subarray(MLKEM768_SPKI_PREFIX.length);
  const skX = x25519PrivateKeyFromRaw(expanded.subarray(64, 96));
  return { skM, skX, pkM, pkX: x25519RawPublicKey(skX) };
}

/** Combiner - §5.3. */
function combine(ssM: Buffer, ssX: Buffer, ctX: Buffer, pkX: Buffer): Buffer {
  return crypto.createHash('sha3-256').update(Buffer.concat([ssM, ssX, ctX, pkX, XWING_LABEL])).digest();
}

/** GenerateKeyPairDerand(sk): the public key for a 32-byte private seed. */
export function xwingPublicKey(sk: Buffer): Buffer {
  assertSupported();
  const { pkM, pkX } = expand(sk);
  return Buffer.concat([pkM, pkX]);
}

/** GenerateKeyPair(): a fresh 32-byte private seed and its 1216-byte public key. */
export function xwingGenerateKeyPair(): { secretKey: Buffer; publicKey: Buffer } {
  const secretKey = crypto.randomBytes(XWING_SK_LEN);
  return { secretKey, publicKey: xwingPublicKey(secretKey) };
}

/**
 * Encapsulate(pk) - §5.4. `ekX` fixes the X25519 ephemeral key for test vectors only;
 * the ML-KEM half is always randomized by node:crypto.
 */
export function xwingEncapsulate(pk: Buffer, ekX?: Buffer): { sharedSecret: Buffer; ciphertext: Buffer } {
  assertSupported();
  if (pk.length !== XWING_PK_LEN) throw new Error('X-Wing: public key must be 1216 bytes');
  const pkXRaw = pk.subarray(MLKEM_PK_LEN);
  const pkM = crypto.createPublicKey({ key: Buffer.concat([MLKEM768_SPKI_PREFIX, pk.subarray(0, MLKEM_PK_LEN)]), format: 'der', type: 'spki' });
  const ek = x25519PrivateKeyFromRaw(ekX ?? crypto.randomBytes(X25519_KEY_LEN));
  const ctX = x25519RawPublicKey(ek);
  const ssX = x25519(ek, x25519PublicKeyFromRaw(pkXRaw));
  const { sharedKey: ssM, ciphertext: ctM } = kem.encapsulate!(pkM);
  return { sharedSecret: combine(ssM, ssX, ctX, pkXRaw), ciphertext: Buffer.concat([ctM, ctX]) };
}

/** Decapsulate(ct, sk) - §5.5. */
export function xwingDecapsulate(ct: Buffer, sk: Buffer): Buffer {
  assertSupported();
  if (ct.length !== XWING_CT_LEN) throw new Error('X-Wing: ciphertext must be 1120 bytes');
  const { skM, skX, pkX } = expand(sk);
  const ctX = ct.subarray(MLKEM_CT_LEN);
  const ssM = kem.decapsulate!(skM, ct.subarray(0, MLKEM_CT_LEN));
  const ssX = x25519(skX, x25519PublicKeyFromRaw(ctX));
  return combine(ssM, ssX, ctX, pkX);
}

// ---- key encodings (§5.8): SPKI / PKCS#8 under id-XWing 1.3.6.1.4.1.62253.25722 ----

const ALG_ID = Buffer.from('300d060b2b0601040183e62d81c87a', 'hex');
const SPKI_PREFIX = Buffer.concat([Buffer.from('308204d4', 'hex'), ALG_ID, Buffer.from('038204c100', 'hex')]);
const PKCS8_PREFIX = Buffer.concat([Buffer.from('3034020100', 'hex'), ALG_ID, Buffer.from('0420', 'hex')]);

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString('base64').replace(/.{1,64}/g, '$&\n');
  return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
}

function fromPem(label: string, pem: string): Buffer | null {
  const m = new RegExp(`-----BEGIN ${label}-----([A-Za-z0-9+/=\\s]+)-----END ${label}-----`).exec(pem);
  return m ? Buffer.from(m[1]!.replace(/\s+/g, ''), 'base64') : null;
}

export function xwingPublicKeyToPem(pk: Buffer): string {
  if (pk.length !== XWING_PK_LEN) throw new Error('X-Wing: public key must be 1216 bytes');
  return toPem('PUBLIC KEY', Buffer.concat([SPKI_PREFIX, pk]));
}

export function xwingPrivateKeyToPem(sk: Buffer): string {
  if (sk.length !== XWING_SK_LEN) throw new Error('X-Wing: private key must be 32 bytes');
  return toPem('PRIVATE KEY', Buffer.concat([PKCS8_PREFIX, sk]));
}

/** The raw public key from an X-Wing SPKI PEM, or null if the PEM is not an X-Wing key. */
export function xwingPublicKeyFromPem(pem: string): Buffer | null {
  const der = fromPem('PUBLIC KEY', pem);
  if (der?.length !== SPKI_PREFIX.length + XWING_PK_LEN || !der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)) return null;
  return der.subarray(SPKI_PREFIX.length);
}

/** The 32-byte seed from an X-Wing PKCS#8 PEM, or null if the PEM is not an X-Wing key. */
export function xwingPrivateKeyFromPem(pem: string): Buffer | null {
  const der = fromPem('PRIVATE KEY', pem);
  if (der?.length !== PKCS8_PREFIX.length + XWING_SK_LEN || !der.subarray(0, PKCS8_PREFIX.length).equals(PKCS8_PREFIX)) return null;
  return Buffer.from(der.subarray(PKCS8_PREFIX.length));
}
