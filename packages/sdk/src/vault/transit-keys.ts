import { type Signer } from '../crypto/signer.js';
import { type Decryptor, type WrapAlg } from '../crypto/envelope.js';
import { signCompact, type JwsAlg, type JwsHeader } from '../crypto/jws.js';
import { NexiFuseError } from '../errors.js';
import type { VaultTransit, DidKeyDirectory } from './ports.js';

function kidFor(did: string): string {
  return `${did}#key-1`;
}

/** A transit key name, or a directory to resolve it from the DID at use time. */
export type KeyNameSource = string | DidKeyDirectory;

async function resolveKeyName(did: string, src: KeyNameSource): Promise<string> {
  if (typeof src === 'string') return src;
  const row = await src.byDid(did);
  if (!row) throw new NexiFuseError('vault_key', `no key record for ${did}`);
  return src.vaultKeyName(row.userId);
}

/** Signer whose private-key operation runs inside Vault transit. Key never leaves. */
export class VaultTransitSigner implements Signer {
  readonly kid: string;
  readonly alg: JwsAlg;
  readonly #keyName: KeyNameSource;
  readonly #vault: VaultTransit;

  constructor(
    readonly did: string,
    keyName: KeyNameSource,
    vault: VaultTransit,
    alg: JwsAlg = 'RS256',
    kid?: string,
  ) {
    if (!vault.sign) {
      throw new NexiFuseError('vault_key', 'VaultTransit.sign is not implemented (need a native asymmetric transit client)');
    }
    this.#keyName = keyName;
    this.#vault = vault;
    this.alg = alg;
    this.kid = kid ?? kidFor(did);
  }

  async signPayload(payload: Buffer): Promise<string> {
    const header: JwsHeader = { alg: this.alg, kid: this.kid, typ: 'nexifuse-attest+jws' };
    const keyName = await resolveKeyName(this.did, this.#keyName);
    return signCompact(payload, header, (input) => this.#vault.sign!(keyName, input, this.alg));
  }

  async signBytes(data: Buffer): Promise<Buffer> {
    return this.#vault.sign!(await resolveKeyName(this.did, this.#keyName), data, this.alg);
  }
}

/** Decryptor whose RSA unwrap runs inside Vault transit. Key never leaves. */
export class VaultTransitDecryptor implements Decryptor {
  readonly #keyName: KeyNameSource;
  readonly #vault: VaultTransit;

  constructor(
    readonly did: string,
    keyName: KeyNameSource,
    vault: VaultTransit,
  ) {
    if (!vault.decryptAsymmetric) {
      throw new NexiFuseError('vault_key', 'VaultTransit.decryptAsymmetric is not implemented (need a native asymmetric transit client)');
    }
    this.#keyName = keyName;
    this.#vault = vault;
  }

  async unwrap(wrap: { alg: WrapAlg; value: string }): Promise<Buffer> {
    if (wrap.alg !== 'RSA-OAEP-256') {
      throw new NexiFuseError('vault_key', `${this.did}: native Vault decrypt supports RSA-OAEP-256 wraps, got ${wrap.alg}`);
    }
    const keyName = await resolveKeyName(this.did, this.#keyName);
    // wrap.value is base64 RSA-OAEP ciphertext; Vault transit expects "vault:v1:<b64>".
    return this.#vault.decryptAsymmetric!(keyName, `vault:v1:${wrap.value}`);
  }
}
