import crypto from 'node:crypto';

/**
 * AES-256-GCM exactly as the SDK uses it everywhere (record payloads, HPKE, the legacy
 * X25519 wrap): a 256-bit key, a 96-bit IV and a 128-bit tag, all pinned. Node accepts
 * other IV lengths and, unless told the expected size, a truncated tag; nothing the SDK
 * writes needs either, so anything else is refused before decryption.
 *
 * Checked against every applicable Wycheproof AES-GCM case (vectors/wycheproof-aes-gcm.json).
 */
export const AES_GCM_KEY_LEN = 32;
export const AES_GCM_IV_LEN = 12;
export const AES_GCM_TAG_LEN = 16;

function assertSizes(key: Buffer, iv: Buffer): void {
  if (key.length !== AES_GCM_KEY_LEN) throw new Error(`AES-256-GCM: key must be ${AES_GCM_KEY_LEN} bytes`);
  if (iv.length !== AES_GCM_IV_LEN) throw new Error(`AES-256-GCM: IV must be ${AES_GCM_IV_LEN} bytes`);
}

/** Encrypt. The caller owns IV uniqueness under a key. */
export function aesGcmSeal(key: Buffer, iv: Buffer, plaintext: Buffer, aad?: Buffer): { ct: Buffer; tag: Buffer } {
  assertSizes(key, iv);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: AES_GCM_TAG_LEN });
  if (aad) cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ct, tag: cipher.getAuthTag() };
}

/** Decrypt and authenticate. Throws on wrong sizes and on any authentication failure. */
export function aesGcmOpen(key: Buffer, iv: Buffer, ct: Buffer, tag: Buffer, aad?: Buffer): Buffer {
  assertSizes(key, iv);
  if (tag.length !== AES_GCM_TAG_LEN) throw new Error(`AES-256-GCM: tag must be ${AES_GCM_TAG_LEN} bytes`);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: AES_GCM_TAG_LEN });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}
