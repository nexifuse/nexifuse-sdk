import crypto, { type KeyObject } from 'node:crypto';
import { signCompact, rawSignWith, type JwsAlg, type JwsHeader, type RawSign } from './jws.js';
import { assertLocalKeyCustodyAllowed } from './key-custody.js';

/**
 * A Signer produces an actor signature WITHOUT exposing key material to the
 * framework. It holds only a `kid` (a public verification-key id) and an `alg`;
 * the private operation is delegated (Vault transit / enclave / wallet).
 *
 * tenet §5 - "Keys never touch the framework. The SDK holds a reference, not a key."
 */
export interface Signer {
  /** verification key id, placed in the JWS header `kid` and resolvable to a public key. */
  readonly kid: string;
  readonly alg: JwsAlg;
  /** Sign a raw payload, returning a compact JWS. */
  signPayload(payload: Buffer): Promise<string>;
  /**
   * Raw signature over `data` with this signer's key, for formats that are not JWS (W3C
   * Data Integrity proofs sign 64 bytes of hashes). Optional: signers without it cannot
   * issue those formats. It grants no power signPayload lacks - both sign caller-chosen
   * content - and the two inputs cannot be confused (JWS inputs are ASCII "eyJ…" text).
   */
  signBytes?(data: Buffer): Promise<Buffer>;
}

/**
 * LocalKeySigner - holds an in-process private KeyObject. For DEV, TESTS, and
 * deterministic vector generation ONLY. Production uses RemoteSigner so the key
 * stays in Vault/enclave.
 */
export class LocalKeySigner implements Signer {
  readonly kid: string;
  readonly alg: JwsAlg;
  readonly #raw: RawSign;

  constructor(privateKey: KeyObject, kid: string, alg: JwsAlg) {
    assertLocalKeyCustodyAllowed('LocalKeySigner');
    this.kid = kid;
    this.alg = alg;
    this.#raw = rawSignWith(privateKey, alg);
  }

  async signPayload(payload: Buffer): Promise<string> {
    const header: JwsHeader = { alg: this.alg, kid: this.kid, typ: 'nexifuse-attest+jws' };
    return signCompact(payload, header, this.#raw);
  }

  async signBytes(data: Buffer): Promise<Buffer> {
    return this.#raw(data);
  }
}

/**
 * RemoteSigner - delegates the raw signing-input -> signature step to an external
 * custodian (Vault transit, HSM, enclave, wallet). The SDK passes the assembled
 * JWS signing-input bytes to `transport` and gets back the signature bytes; it
 * never sees the private key. `identityRef` (e.g. "vault:agent-123") is what an
 * app developer configures.
 */
export class RemoteSigner implements Signer {
  readonly kid: string;
  readonly alg: JwsAlg;
  readonly identityRef: string;
  readonly #transport: (signingInput: Buffer, ctx: { kid: string; alg: JwsAlg; identityRef: string }) => Promise<Buffer>;

  constructor(opts: {
    identityRef: string;
    kid: string;
    alg: JwsAlg;
    transport: (signingInput: Buffer, ctx: { kid: string; alg: JwsAlg; identityRef: string }) => Promise<Buffer>;
  }) {
    this.identityRef = opts.identityRef;
    this.kid = opts.kid;
    this.alg = opts.alg;
    this.#transport = opts.transport;
  }

  async signPayload(payload: Buffer): Promise<string> {
    const header: JwsHeader = { alg: this.alg, kid: this.kid, typ: 'nexifuse-attest+jws' };
    return signCompact(payload, header, (input) =>
      this.#transport(input, { kid: this.kid, alg: this.alg, identityRef: this.identityRef }),
    );
  }

  async signBytes(data: Buffer): Promise<Buffer> {
    return this.#transport(data, { kid: this.kid, alg: this.alg, identityRef: this.identityRef });
  }
}

/** Generate a dev Ed25519 keypair plus a ready LocalKeySigner. Tests/vectors only. */
export function generateEd25519Signer(kid: string): {
  signer: LocalKeySigner;
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { signer: new LocalKeySigner(privateKey, kid, 'EdDSA'), publicKey, privateKey };
}

/** Deterministic Ed25519 keypair from a 32-byte seed - reproducible vectors only. */
export function ed25519FromSeed(seed: Buffer, kid: string): {
  signer: LocalKeySigner;
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  if (seed.length !== 32) throw new Error('ed25519 seed must be 32 bytes');
  // RFC 8410 PKCS#8 prefix for Ed25519 private keys, followed by the 32-byte seed.
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    seed,
  ]);
  const privateKey = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  const publicKey = crypto.createPublicKey(privateKey);
  return { signer: new LocalKeySigner(privateKey, kid, 'EdDSA'), publicKey, privateKey };
}
