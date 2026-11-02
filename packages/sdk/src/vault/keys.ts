/**
 * Vault-backed DID key adapters.
 *
 *   DidKeyRecord.publicKeyPem           -> plaintext RSA SPKI PEM  (verify + wrap)
 *   DidKeyRecord.encryptedPrivateKey    -> "vault:v1:..."          (transit-wrapped PKCS#8 PEM)
 *   vault transit key                   -> directory.vaultKeyName(userId)
 *
 * Private key material is recovered from Vault only for the duration of one
 * operation and never persisted by the SDK.
 */
import crypto, { type KeyObject } from 'node:crypto';
import { signCompact, rawSignWith, type JwsHeader } from '../crypto/jws.js';
import { assertLocalKeyCustodyAllowed } from '../crypto/key-custody.js';
import { unwrapKeyWith, type Decryptor, type EncryptionKeyResolver, type RecipientKey, type WrapAlg } from '../crypto/envelope.js';
import type { Signer } from '../crypto/signer.js';
import type { DidResolver, DidDocument } from '../identity/did.js';
import { NexiFuseError } from '../errors.js';
import { defaultVaultKeyName, type DidKeyDirectory, type DidKeyRecord, type VaultTransit } from './ports.js';

const kidFor = (did: string) => `${did}#key-1`;

/** In-memory directory for tests / simple hosts that don't have a key table yet. */
export class InMemoryDidKeyDirectory implements DidKeyDirectory {
  #byDid = new Map<string, DidKeyRecord>();
  #byUser = new Map<string, DidKeyRecord>();
  constructor(private readonly keyName = defaultVaultKeyName) {}

  put(row: DidKeyRecord): void {
    this.#byDid.set(row.did, row);
    this.#byUser.set(row.userId, row);
  }

  async byDid(did: string): Promise<DidKeyRecord | null> {
    return this.#byDid.get(did) ?? null;
  }

  async byUserId(userId: string): Promise<DidKeyRecord | null> {
    return this.#byUser.get(userId) ?? null;
  }

  vaultKeyName(userId: string): string {
    return this.keyName(userId);
  }
}

/** did -> public verification key from the directory's public PEM. */
export class VaultDidResolver implements DidResolver {
  constructor(private readonly dir: DidKeyDirectory) {}

  async resolve(did: string): Promise<DidDocument | null> {
    const row = await this.dir.byDid(did);
    if (!row) return null;
    return {
      id: did,
      verificationMethod: [
        { id: kidFor(did), controller: did, publicKeyPem: row.publicKeyPem, alg: 'RS256' },
      ],
    };
  }

  async resolveKey(kid: string): Promise<KeyObject | null> {
    const did = kid.includes('#') ? kid.slice(0, kid.indexOf('#')) : kid;
    const row = await this.dir.byDid(did);
    return row ? crypto.createPublicKey(row.publicKeyPem) : null;
  }
}

/** Hub-compatible alias. */
export { VaultDidResolver as PatientKeyDidResolver };

/** did -> RSA public encryption key, used to wrap a record's content key. */
export class VaultEncryptionKeyResolver implements EncryptionKeyResolver {
  constructor(private readonly dir: DidKeyDirectory) {}

  async encKeyFor(did: string): Promise<RecipientKey | null> {
    const row = await this.dir.byDid(did);
    if (!row) return null;
    return { did, kid: kidFor(did), alg: 'RSA-OAEP-256', publicKeyPem: row.publicKeyPem };
  }
}

/** Hub-compatible alias. */
export { VaultEncryptionKeyResolver as PatientKeyEncryptionResolver };

/** Recover a DID's private key from Vault for the duration of one operation. */
async function withPrivateKey<T>(
  did: string,
  dir: DidKeyDirectory,
  vault: VaultTransit,
  fn: (key: KeyObject) => T | Promise<T>,
): Promise<T> {
  const row = await dir.byDid(did);
  if (!row) throw new NexiFuseError('vault_key', `no key record for ${did}`);
  const pem = await vault.decrypt(dir.vaultKeyName(row.userId), row.encryptedPrivateKey);
  const key = crypto.createPrivateKey(pem.toString('utf8'));
  try {
    return await fn(key);
  } finally {
    pem.fill(0);
  }
}

/**
 * Signer for attestations / grants. Signs RS256 with the DID's RSA key recovered
 * from Vault per call. The public half is what verify() resolves.
 */
export class VaultRsaSigner implements Signer {
  readonly alg = 'RS256' as const;
  readonly kid: string;
  constructor(
    readonly did: string,
    private readonly dir: DidKeyDirectory,
    private readonly vault: VaultTransit,
  ) {
    assertLocalKeyCustodyAllowed('VaultRsaSigner');
    this.kid = kidFor(did);
  }

  async signPayload(payload: Buffer): Promise<string> {
    const header: JwsHeader = { alg: this.alg, kid: this.kid, typ: 'nexifuse-attest+jws' };
    return withPrivateKey(this.did, this.dir, this.vault, (key) =>
      signCompact(payload, header, rawSignWith(key, 'RS256')),
    );
  }

  async signBytes(data: Buffer): Promise<Buffer> {
    return withPrivateKey(this.did, this.dir, this.vault, async (key) => rawSignWith(key, 'RS256')(data));
  }
}

/** Decryptor that opens this DID's envelope (RSA-OAEP) with the Vault-held key. */
export class VaultRsaDecryptor implements Decryptor {
  constructor(
    readonly did: string,
    private readonly dir: DidKeyDirectory,
    private readonly vault: VaultTransit,
  ) {
    assertLocalKeyCustodyAllowed('VaultRsaDecryptor');
  }

  async unwrap(wrap: { alg: WrapAlg; value: string }): Promise<Buffer> {
    if (wrap.alg !== 'RSA-OAEP-256') {
      throw new NexiFuseError(
        'vault_key',
        `${this.did} holds an RSA key; cannot unwrap a ${wrap.alg} envelope`,
      );
    }
    return withPrivateKey(this.did, this.dir, this.vault, (key) => unwrapKeyWith(wrap, key));
  }
}
