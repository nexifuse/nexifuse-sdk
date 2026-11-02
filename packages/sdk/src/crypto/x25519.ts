import crypto, { type KeyObject } from 'node:crypto';

/**
 * X25519 (RFC 7748) raw-key handling shared by HPKE, X-Wing and the legacy wrap. One place
 * converts raw 32-byte keys to node:crypto KeyObjects and one place computes the shared
 * secret, refusing the all-zero result a low-order public key produces. Checked against
 * Wycheproof's X25519 vectors (vectors/wycheproof-x25519.json).
 */

export const X25519_KEY_LEN = 32;
const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

/** A private key from its 32 raw bytes. */
export function x25519PrivateKeyFromRaw(raw: Buffer): KeyObject {
  if (raw.length !== X25519_KEY_LEN) throw new Error('X25519: private key must be 32 bytes');
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: 'der', type: 'pkcs8' });
}

/** A public key from its 32 raw bytes (the u-coordinate). */
export function x25519PublicKeyFromRaw(raw: Buffer): KeyObject {
  if (raw.length !== X25519_KEY_LEN) throw new Error('X25519: public key must be 32 bytes');
  return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: raw.toString('base64url') }, format: 'jwk' });
}

/** The raw 32-byte public key of a public or private KeyObject. */
export function x25519RawPublicKey(key: KeyObject): Buffer {
  const pub = key.type === 'private' ? crypto.createPublicKey(key) : key;
  const { x } = pub.export({ format: 'jwk' });
  return Buffer.from(x!, 'base64url');
}

/** X25519(sk, pk). Throws instead of returning the all-zero secret (RFC 9180 §7.1.4). */
export function x25519(sk: KeyObject, pk: KeyObject): Buffer {
  const z = crypto.diffieHellman({ privateKey: sk, publicKey: pk });
  if (z.every((b) => b === 0)) throw new Error('X25519: shared secret is all zeros (low-order public key)');
  return z;
}
