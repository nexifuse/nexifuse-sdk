import crypto, { type KeyObject } from 'node:crypto';
import type { JwsAlg } from '../crypto/jws.js';

/**
 * DID resolution. Maps `did:nxid:*` identities (and their verification key
 * ids) to public keys. Verification is offline given a resolver snapshot; in
 * production the resolver is backed by Core/Hub's DID registry, but a verifier
 * can also carry a self-contained snapshot (an "evidence bundle") so a third
 * party can re-verify with zero network and zero trust in us.
 */

export interface VerificationMethod {
  /** full key id, e.g. "did:nxid:8467e0ce-1041-5f72-8f26-fa865fcbc3e6#key-1". */
  id: string;
  controller: string; // the DID
  /** SPKI PEM public key. */
  publicKeyPem: string;
  alg: JwsAlg;
}

/** A DID and its verification methods (public keys), as a `DidResolver` returns it. */
export interface DidDocument {
  id: string;
  verificationMethod: VerificationMethod[];
}

/**
 * Looks up public keys for DIDs and full key ids (`kid`, e.g. "did:nxid:8467e0ce-1041-5f72-8f26-fa865fcbc3e6#key-1").
 * `verify()` uses `resolveKey()` for actor, grant and approval signatures. Both methods return
 * null for an unknown DID or key, which verification treats as a failure.
 */
export interface DidResolver {
  resolve(did: string): Promise<DidDocument | null>;
  /** Resolve a public key by its full `kid`. */
  resolveKey(kid: string): Promise<KeyObject | null>;
}

/**
 * A `DidResolver` over in-process maps, filled by `register()`, `registerKey()` or
 * `fromSnapshot()`; `snapshot()` exports it for evidence bundles. A `kid` that was not
 * registered resolves to the first verification method of its DID (the part before `#`).
 */
export class InMemoryDidResolver implements DidResolver {
  #docs = new Map<string, DidDocument>();
  #keys = new Map<string, KeyObject>();

  register(doc: DidDocument): void {
    this.#docs.set(doc.id, doc);
    for (const vm of doc.verificationMethod) {
      this.#keys.set(vm.id, crypto.createPublicKey(vm.publicKeyPem));
    }
  }

  /** Convenience: register a single key under a DID, deriving the doc. */
  registerKey(did: string, kid: string, publicKey: KeyObject, alg: JwsAlg): void {
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const existing = this.#docs.get(did);
    const vm: VerificationMethod = { id: kid, controller: did, publicKeyPem, alg };
    if (existing) {
      existing.verificationMethod = existing.verificationMethod.filter((m) => m.id !== kid).concat(vm);
    } else {
      this.#docs.set(did, { id: did, verificationMethod: [vm] });
    }
    this.#keys.set(kid, publicKey);
  }

  async resolve(did: string): Promise<DidDocument | null> {
    return this.#docs.get(did) ?? null;
  }

  async resolveKey(kid: string): Promise<KeyObject | null> {
    if (this.#keys.has(kid)) return this.#keys.get(kid)!;
    // Fall back: kid with no fragment -> first verification method of the DID.
    const did = kid.includes('#') ? kid.slice(0, kid.indexOf('#')) : kid;
    const doc = this.#docs.get(did);
    if (doc?.verificationMethod[0]) {
      return crypto.createPublicKey(doc.verificationMethod[0].publicKeyPem);
    }
    return null;
  }

  /** Export the full registry as a portable snapshot (for evidence bundles). */
  snapshot(): DidDocument[] {
    return [...this.#docs.values()].map((d) => ({
      id: d.id,
      verificationMethod: d.verificationMethod.map((v) => ({ ...v })),
    }));
  }

  static fromSnapshot(docs: DidDocument[]): InMemoryDidResolver {
    const r = new InMemoryDidResolver();
    for (const d of docs) r.register(d);
    return r;
  }
}
