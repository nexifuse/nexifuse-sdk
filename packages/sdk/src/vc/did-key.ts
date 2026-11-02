import crypto, { type KeyObject } from 'node:crypto';
import { multibaseDecode, multibaseEncode } from '../crypto/base58.js';

/**
 * did:key for Ed25519 (W3C did:key method, Multikey): "did:key:z6Mk…", where the multibase
 * value is base58btc(0xed 0x01 || 32-byte public key). Lets verifyDataIntegrityProof check
 * credentials from issuers outside the NexiFuse DID registry, e.g. the W3C test vectors.
 */

const ED25519_PUB = Buffer.from([0xed, 0x01]);

/**
 * The Multikey value of an Ed25519 public key, "z" + base58btc(0xed 0x01 || key), as used in
 * did:key ids. Throws for any other key type: an X25519 key has the same raw size and would
 * otherwise get an Ed25519 did:key that no signature can match.
 */
export function ed25519PublicKeyMultibase(publicKey: KeyObject): string {
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`did:key: expected an Ed25519 public key, got ${publicKey.asymmetricKeyType ?? publicKey.type}`);
  }
  const { x } = publicKey.export({ format: 'jwk' });
  return multibaseEncode(Buffer.concat([ED25519_PUB, Buffer.from(x!, 'base64url')]));
}

/** The did:key verification method id for an Ed25519 public key ("did:key:z…#z…"). */
export function ed25519DidKey(publicKey: KeyObject): string {
  const mb = ed25519PublicKeyMultibase(publicKey);
  return `did:key:${mb}#${mb}`;
}

/**
 * The Ed25519 public key a did:key verification method names, or null if `vm` is not an
 * Ed25519 did:key (or its fragment names a different key).
 */
export function resolveEd25519DidKey(vm: string): KeyObject | null {
  const m = /^did:key:(z[1-9A-HJ-NP-Za-km-z]+)(?:#(z[1-9A-HJ-NP-Za-km-z]+))?$/.exec(vm);
  if (!m || (m[2] !== undefined && m[2] !== m[1])) return null;
  let raw: Buffer;
  try {
    raw = multibaseDecode(m[1]!);
  } catch {
    return null;
  }
  if (raw.length !== 34 || !raw.subarray(0, 2).equals(ED25519_PUB)) return null;
  return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.subarray(2).toString('base64url') }, format: 'jwk' });
}
