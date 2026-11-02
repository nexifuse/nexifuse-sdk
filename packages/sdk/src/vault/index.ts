/**
 * HashiCorp Vault key custody for @nexifuse/sdk.
 *
 * Host project sets VAULT_ADDR / VAULT_TOKEN (and implements DidKeyDirectory).
 * The SDK owns transit HTTP, RSA PEM unwrap, signing, and envelope decrypt.
 */
export {
  type VaultTransit,
  type DidKeyRecord,
  type DidKeyDirectory,
  type PatientKeyRow,
  type PatientKeyDirectory,
  defaultVaultKeyName,
} from './ports.js';

export { VaultTransitClient, type VaultClientOptions } from './client.js';

export {
  InMemoryDidKeyDirectory,
  VaultDidResolver,
  PatientKeyDidResolver,
  VaultEncryptionKeyResolver,
  PatientKeyEncryptionResolver,
  VaultRsaSigner,
  VaultRsaDecryptor,
} from './keys.js';

// Native-transit custody: the private key never materializes (production path).
export { VaultTransitSigner, VaultTransitDecryptor, type KeyNameSource } from './transit-keys.js';

export {
  provisionRsaIdentity,
  provisionNativeRsaIdentity,
  type ProvisionRsaIdentityOpts,
  type ProvisionNativeRsaOpts,
  type ProvisionedRsaIdentity,
} from './provision.js';

export {
  createVaultKeyAdapters,
  createVaultTransitKeyAdapters,
  type VaultKeyAdapters,
} from './wire.js';
