/**
 * One-shot wiring: Vault + DidKeyDirectory -> the adapters SecureRecordService needs.
 * Host supplies env/Vault + a directory backed by their store; the SDK does the rest.
 */
import type { Decryptor, EncryptionKeyResolver } from '../crypto/envelope.js';
import type { Signer } from '../crypto/signer.js';
import type { DidResolver } from '../identity/did.js';
import type { DidKeyDirectory, VaultTransit } from './ports.js';
import {
  VaultDidResolver,
  VaultEncryptionKeyResolver,
  VaultRsaDecryptor,
  VaultRsaSigner,
} from './keys.js';
import { VaultTransitSigner, VaultTransitDecryptor } from './transit-keys.js';

/**
 * What the Vault wiring functions return. `resolver`, `encKeys`, and `signerFor` slot into
 * `SecureRecordDeps`; `decryptorFor` supplies the `Decryptor` for reads and grants. Keys are
 * RSA: `encKeys` yields `RSA-OAEP-256` recipient keys and the decryptors unwrap only those.
 */
export interface VaultKeyAdapters {
  resolver: DidResolver;
  encKeys: EncryptionKeyResolver;
  signerFor(did: string): Signer;
  decryptorFor(did: string): Decryptor;
}

/**
 * Native custody adapters (the production path): RS256 signing and RSA-OAEP unwrap run inside
 * Vault transit, so the private key never leaves Vault; the key name comes from `dir` per call.
 * `signerFor` and `decryptorFor` throw if `vault` lacks `sign` or `decryptAsymmetric`. Pairs
 * with `provisionNativeRsaIdentity`.
 */
export function createVaultTransitKeyAdapters(vault: VaultTransit, dir: DidKeyDirectory): VaultKeyAdapters {
  return {
    resolver: new VaultDidResolver(dir),
    encKeys: new VaultEncryptionKeyResolver(dir),
    signerFor: (did) => new VaultTransitSigner(did, dir, vault),
    decryptorFor: (did) => new VaultTransitDecryptor(did, dir, vault),
  };
}

/**
 * Legacy custody adapters: per operation, the signer and decryptor transit-decrypt the DID's
 * wrapped RSA private PEM from `dir`, use it in-process, then zero the PEM buffer. `signerFor`
 * and `decryptorFor` throw under `NODE_ENV=production` unless `NEXIFUSE_ALLOW_LOCAL_KEYS=1`;
 * use `createVaultTransitKeyAdapters` there. Pairs with `provisionRsaIdentity`.
 */
export function createVaultKeyAdapters(vault: VaultTransit, dir: DidKeyDirectory): VaultKeyAdapters {
  return {
    resolver: new VaultDidResolver(dir),
    encKeys: new VaultEncryptionKeyResolver(dir),
    signerFor: (did) => new VaultRsaSigner(did, dir, vault),
    decryptorFor: (did) => new VaultRsaDecryptor(did, dir, vault),
  };
}
