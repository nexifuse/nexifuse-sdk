/**
 * Vault key-custody ports. Host projects implement the directory (DB / Hub table /
 * in-memory); the SDK owns the transit client and the sign/unwrap adapters.
 *
 * Two custody modes share these ports:
 *
 *   NATIVE (recommended, production) - `provisionNativeRsaIdentity` +
 *   VaultTransitSigner/Decryptor. The transit key IS an asymmetric key (rsa-* /
 *   ed25519); sign and RSA unwrap run INSIDE Vault (`sign`, `decryptAsymmetric`) and
 *   the private key never materializes. `encryptedPrivateKey` is empty.
 *
 *   LEGACY (migration window / dev) - `provisionRsaIdentity` +
 *   VaultRsaSigner/Decryptor. Transit holds an `aes256-gcm96` key that WRAPS each DID's
 *   RSA private-key PEM (`vault:v1:...`); per operation the SDK transit-decrypts the
 *   PEM, uses it, and scrubs the bytes - so the key is briefly materialized. These
 *   adapters refuse to construct under NODE_ENV=production.
 *
 * Both keep plaintext public PEM in the directory. Default key name
 * `patient-rsa-<userId>` (compatible with the existing Hub/Core stack).
 */

/** HashiCorp Vault transit engine (encrypt / decrypt / optional key create). */
export interface VaultTransit {
  /** transit/encrypt/<keyName> - returns "vault:v1:..." */
  encrypt(keyName: string, plaintext: Buffer): Promise<string>;
  /** transit/decrypt/<keyName> - takes "vault:v1:...", returns plaintext bytes */
  decrypt(keyName: string, ciphertext: string): Promise<Buffer>;
  /**
   * Ensure a transit key exists (aes256-gcm96). Optional - hosts that pre-provision
   * keys can omit this. Idempotent when the key already exists.
   */
  ensureKey?(keyName: string): Promise<void>;

  sign?(keyName: string, input: Buffer, alg: 'RS256' | 'EdDSA'): Promise<Buffer>;

  decryptAsymmetric?(keyName: string, ciphertext: string): Promise<Buffer>;

  ensureAsymmetricKey?(keyName: string, type: 'rsa-2048' | 'rsa-3072' | 'rsa-4096' | 'ed25519'): Promise<void>;

  getPublicKey?(keyName: string): Promise<string>;
}

/** One DID's keys as stored by the host (e.g. Hub `patient_keys`). */
export interface DidKeyRecord {
  /** host-local user id used to derive the transit key name. */
  userId: string;
  did: string;
  /** plaintext SPKI PEM - verify + envelope wrap. */
  publicKeyPem: string;
  /** "vault:v1:..." - RSA private key PEM, wrapped by Vault transit. */
  encryptedPrivateKey: string;
}

/** did / userId -> key record. Back with your DB, Hub table, or InMemoryDidKeyDirectory. */
export interface DidKeyDirectory {
  byDid(did: string): Promise<DidKeyRecord | null>;
  /**
   * Look up by authenticated user id. How a session becomes the DID named on a
   * receipt, so identity never has to be taken from the request body.
   */
  byUserId(userId: string): Promise<DidKeyRecord | null>;
  /** Vault transit key name that wraps this user's private key. */
  vaultKeyName(userId: string): string;
}

/** Hub-compatible aliases (same shape as the Hub's `patient_keys` rows). */
export type PatientKeyRow = DidKeyRecord;
/** Hub-compatible alias for `DidKeyDirectory`. */
export type PatientKeyDirectory = DidKeyDirectory;

/** Default transit key naming used by the Hub/Core stack. */
export function defaultVaultKeyName(userId: string): string {
  return `patient-rsa-${userId}`;
}
