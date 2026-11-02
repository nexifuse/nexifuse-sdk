/**
 * Provision a new RSA DID identity whose private key is wrapped by Vault transit.
 * Host projects call this once per user, then persist the returned DidKeyRecord.
 */
import crypto from 'node:crypto';
import { NexiFuseError } from '../errors.js';
import type { DidKeyRecord, VaultTransit } from './ports.js';
import { defaultVaultKeyName } from './ports.js';

/**
 * Options for `provisionRsaIdentity`, which generates the RSA key in-process and stores its
 * private PEM wrapped by a Vault transit key (legacy custody).
 */
export interface ProvisionRsaIdentityOpts {
  vault: VaultTransit;
  did: string;
  userId: string;
  /** override transit key name; default patient-rsa-<userId>. */
  vaultKeyName?: string;
  /** RSA modulus bits; default 2048. */
  modulusLength?: number;
  /**
   * Create the transit key if missing. Requires vault.ensureKey.
   * Default true when ensureKey is present.
   */
  ensureTransitKey?: boolean;
}

/**
 * Result of `provisionRsaIdentity` or `provisionNativeRsaIdentity`: the `DidKeyRecord` to persist
 * in the host's directory and the transit key name used. `row.encryptedPrivateKey` is empty
 * for a native identity.
 */
export interface ProvisionedRsaIdentity {
  row: DidKeyRecord;
  /** same as row.publicKeyPem - convenience for immediate encKey registration. */
  publicKeyPem: string;
  vaultKeyName: string;
}

/**
 * Options for `provisionNativeRsaIdentity`. `keyType` defaults to `rsa-2048` and
 * `vaultKeyName` to `patient-rsa-<userId>`.
 */
export interface ProvisionNativeRsaOpts {
  vault: VaultTransit;
  did: string;
  userId: string;
  vaultKeyName?: string;
  keyType?: 'rsa-2048' | 'rsa-3072' | 'rsa-4096';
}

/**
 * Ensures an asymmetric RSA transit key exists for the user and returns a `DidKeyRecord`
 * holding its public PEM. The private key stays in Vault, so `encryptedPrivateKey` is empty.
 * Throws a `vault_config` `NexiFuseError` if `vault` lacks `ensureAsymmetricKey` or
 * `getPublicKey`.
 */
export async function provisionNativeRsaIdentity(opts: ProvisionNativeRsaOpts): Promise<ProvisionedRsaIdentity> {
  const keyName = opts.vaultKeyName ?? defaultVaultKeyName(opts.userId);
  if (!opts.vault.ensureAsymmetricKey || !opts.vault.getPublicKey) {
    throw new NexiFuseError(
      'vault_config',
      'native provisioning requires a VaultTransit with ensureAsymmetricKey + getPublicKey (e.g. VaultTransitClient)',
    );
  }
  await opts.vault.ensureAsymmetricKey(keyName, opts.keyType ?? 'rsa-2048');
  const publicKeyPem = await opts.vault.getPublicKey(keyName);
  const row: DidKeyRecord = {
    userId: opts.userId,
    did: opts.did,
    publicKeyPem,
    encryptedPrivateKey: '',
  };
  return { row, publicKeyPem, vaultKeyName: keyName };
}

/** Generate an RSA keypair, wrap the private PEM in Vault, return a persistable record. */
export async function provisionRsaIdentity(opts: ProvisionRsaIdentityOpts): Promise<ProvisionedRsaIdentity> {
  const keyName = opts.vaultKeyName ?? defaultVaultKeyName(opts.userId);
  const ensure = opts.ensureTransitKey ?? typeof opts.vault.ensureKey === 'function';
  if (ensure) {
    if (!opts.vault.ensureKey) {
      throw new NexiFuseError(
        'vault_config',
        'ensureTransitKey requires a VaultTransit that implements ensureKey (e.g. VaultTransitClient)',
      );
    }
    await opts.vault.ensureKey(keyName);
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: opts.modulusLength ?? 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const publicKeyPem = publicKey;
  const privatePem = Buffer.from(privateKey, 'utf8');
  try {
    const encryptedPrivateKey = await opts.vault.encrypt(keyName, privatePem);
    const row: DidKeyRecord = {
      userId: opts.userId,
      did: opts.did,
      publicKeyPem,
      encryptedPrivateKey,
    };
    return { row, publicKeyPem, vaultKeyName: keyName };
  } finally {
    privatePem.fill(0);
  }
}
