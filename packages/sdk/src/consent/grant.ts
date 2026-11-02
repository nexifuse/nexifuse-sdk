import { type KeyObject } from 'node:crypto';
import type { PurposeOfUse, ConsentMethod } from '../schema/attestation.js';
import type { Signer } from '../crypto/signer.js';
import { canonicalBytes } from '../crypto/canonical.js';
import { verifyCompact, decodeCompact } from '../crypto/jws.js';
import type { DidResolver } from '../identity/did.js';

/**
 * Explicit consent. The existing system records consent IMPLICITLY as an array of
 * RSA envelopes with no scope, expiry, or history (audit gap #2). A Grant makes
 * consent first-class and verifiable: scoped, expiring, patient-signed, with a
 * revoke-with-history trail. It maps onto an existing envelope + the Midnight
 * grant_permission(drawId, did) record - it does not replace them.
 */

export interface Grant {
  /** "draw:<drawId>#<granteeDid>" */
  grantRef: string;
  subject: string; // patient DID (data owner)
  grantee: string; // DID the access is granted to
  resource: { drawId: number };
  /** resource-type scope (ship first; field-level later - DECISIONS §10.3). */
  scope: { fhir: string[] };
  /** purposes this grant authorizes. */
  purpose: PurposeOfUse[];
  method: ConsentMethod;
  issuedAt: string;
  expiresAt?: string;
  /** set when revoked; history is preserved in the event log. */
  revokedAt?: string;
  /** patient signature over the grant body - verifiable offline by a third party. */
  proof?: { sig: string };
}

/** Builds the grant reference for a record and grantee: `draw:<drawId>#<granteeDid>`. */
export function grantRefFor(drawId: number, granteeDid: string): string {
  return `draw:${drawId}#${granteeDid}`;
}

/** The body a patient signs: the grant minus its mutable/revocation/proof fields. */
export function grantSigningBody(g: Grant): Omit<Grant, 'proof' | 'revokedAt'> {
  const { proof: _p, revokedAt: _r, ...body } = g;
  return body;
}

/**
 * Signs the canonical bytes of `grantSigningBody(g)` and returns a copy of `g` with the compact JWS
 * in `proof.sig`, replacing any existing proof. Sign with the patient's key: `verifyGrantSig`
 * rejects a signature whose `kid` does not belong to `g.subject`. `revokedAt` is not signed.
 */
export async function signGrant(g: Grant, signer: Signer): Promise<Grant> {
  const sig = await signer.signPayload(canonicalBytes(grantSigningBody(g)));
  return { ...g, proof: { sig } };
}

/** Verify the patient signature on a grant (the kid in the JWS must belong to the subject). */
export async function verifyGrantSig(
  g: Grant,
  resolver: DidResolver,
): Promise<{ ok: boolean; reason?: string }> {
  if (!g.proof?.sig) return { ok: false, reason: 'grant is unsigned' };
  let kid: string;
  try {
    kid = decodeCompact(g.proof.sig).header.kid;
  } catch (e) {
    return { ok: false, reason: `grant sig decode: ${(e as Error).message}` };
  }
  const controller = kid.includes('#') ? kid.slice(0, kid.indexOf('#')) : kid;
  if (controller !== g.subject) {
    return { ok: false, reason: `grant signed by ${controller}, not subject ${g.subject}` };
  }
  const key: KeyObject | null = await resolver.resolveKey(kid);
  if (!key) return { ok: false, reason: `cannot resolve grant signing key ${kid}` };
  // The JWS payload must equal the canonical signing body.
  const parts = decodeCompact(g.proof.sig);
  const expected = canonicalBytes(grantSigningBody(g));
  if (!parts.payload.equals(expected)) {
    return { ok: false, reason: 'grant signature payload does not match grant body' };
  }
  const v = verifyCompact(g.proof.sig, key);
  return v.ok ? { ok: true } : { ok: false, reason: v.reason ?? 'grant signature invalid' };
}

/**
 * One event in a grant's history, as `GrantStore.history` returns it: a grant (a version of
 * `grant.grantRef`) or a revocation of `grantRef`, with an optional reason.
 */
export type ConsentEvent =
  | { kind: 'grant'; at: string; grant: Grant }
  | { kind: 'revoke'; at: string; grantRef: string; reason?: string | undefined };

/**
 * Validity of a grant AT A GIVEN TIME. Decision §10.4: revoke invalidates FUTURE
 * access, not past attestations - so a grant is valid at T iff it was issued by T,
 * not expired by T, and not revoked strictly before/at... we treat revocation as
 * effective from `revokedAt` onward: access at T < revokedAt is still valid.
 */
export function grantValidAt(g: Grant, at: string): { ok: boolean; reason?: string } {
  const t = Date.parse(at);
  if (Number.isNaN(t)) return { ok: false, reason: 'invalid time' };
  if (Date.parse(g.issuedAt) > t) return { ok: false, reason: 'grant not yet issued at time' };
  if (g.expiresAt && Date.parse(g.expiresAt) < t) return { ok: false, reason: 'grant expired before time' };
  if (g.revokedAt && Date.parse(g.revokedAt) <= t) return { ok: false, reason: 'grant revoked at/before time' };
  return { ok: true };
}

/**
 * Storage for consent grants keyed by `grantRef`, keeping every version and revocation as history.
 * `get` returns the latest version; `verify()` resolves consent through `getAt` at the receipt's
 * `issuedAt`, so an implementation must return the version in effect at that time, not the latest.
 */
export interface GrantStore {
  grant(grant: Grant): Promise<Grant>;
  revoke(grantRef: string, at: string, reason?: string): Promise<void>;
  /** current materialized grant (carrying revokedAt if revoked), or null. */
  get(grantRef: string): Promise<Grant | null>;
  /**
   * the grant VERSION that was in effect at time `at` - the newest version
   * whose issuedAt <= at, with any revocation up to `at` applied. A later re-grant
   * (a new version issued after `at`) MUST NOT be returned, so a historical receipt
   * keeps verifying against the consent that was active when it was issued.
   * Required: verify() always resolves historical consent through getAt.
   */
  getAt(grantRef: string, at: string): Promise<Grant | null>;
  /**
   * whether the grant version active at `at` authorizes access at that time.
   * Must use getAt semantics - not the latest version - so historical checks stay correct.
   */
  validAt(grantRef: string, at: string): Promise<{ ok: boolean; reason?: string | undefined; grant?: Grant | undefined }>;
  history(grantRef: string): Promise<ConsentEvent[]>;
  snapshot(): Promise<Grant[]>;
}

/** In-memory event-sourced grant store: append-only events, materialized on read. */
export class InMemoryGrantStore implements GrantStore {
  #events: ConsentEvent[] = [];

  async grant(grant: Grant): Promise<Grant> {
    this.#events.push({ kind: 'grant', at: grant.issuedAt, grant });
    return grant;
  }
  async revoke(grantRef: string, at: string, reason?: string): Promise<void> {
    this.#events.push({ kind: 'revoke', at, grantRef, reason });
  }
  async get(grantRef: string): Promise<Grant | null> {
    let materialized: Grant | null = null;
    for (const e of this.#events) {
      if (e.kind === 'grant' && e.grant.grantRef === grantRef) materialized = { ...e.grant };
      if (e.kind === 'revoke' && e.grantRef === grantRef && materialized && !materialized.revokedAt) {
        materialized.revokedAt = e.at;
      }
    }
    return materialized;
  }
  /** materialize the grant version effective AT `at`, ignoring later versions. */
  async getAt(grantRef: string, at: string): Promise<Grant | null> {
    const t = Date.parse(at);
    if (Number.isNaN(t)) return null;
    let effective: Grant | null = null;
    for (const e of this.#events) {
      if (e.kind === 'grant' && e.grant.grantRef === grantRef && Date.parse(e.grant.issuedAt) <= t) {
        // A newer version issued by `at` supersedes the older one (and clears its revocation).
        effective = { ...e.grant };
      } else if (
        e.kind === 'revoke' && e.grantRef === grantRef && effective && !effective.revokedAt &&
        Date.parse(e.at) <= t && Date.parse(e.at) >= Date.parse(effective.issuedAt)
      ) {
        effective.revokedAt = e.at;
      }
    }
    return effective;
  }
  async validAt(grantRef: string, at: string): Promise<{ ok: boolean; reason?: string | undefined; grant?: Grant | undefined }> {
    const g = await this.getAt(grantRef, at);
    if (!g) return { ok: false, reason: 'grant not found' };
    const v = grantValidAt(g, at);
    return { ...v, grant: g };
  }
  async history(grantRef: string): Promise<ConsentEvent[]> {
    return this.#events.filter((e) =>
      e.kind === 'grant' ? e.grant.grantRef === grantRef : e.grantRef === grantRef,
    );
  }
  async snapshot(): Promise<Grant[]> {
    const refs = new Set<string>();
    for (const e of this.#events) refs.add(e.kind === 'grant' ? e.grant.grantRef : e.grantRef);
    const out: Grant[] = [];
    for (const ref of refs) {
      const g = await this.get(ref);
      if (g) out.push(g);
    }
    return out;
  }
}
