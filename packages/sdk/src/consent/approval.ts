import { type KeyObject } from 'node:crypto';
import type { Signer } from '../crypto/signer.js';
import { canonicalBytes } from '../crypto/canonical.js';
import { verifyCompact, decodeCompact } from '../crypto/jws.js';
import type { DidResolver } from '../identity/did.js';
import type { ActionVerb } from '../schema/attestation.js';

/**
 * Signed approval evidence. A policy obligation that requires human review -
 * high-risk write approval, or a break-glass review - is discharged ONLY by a
 * reviewer's SIGNATURE, never by a caller-supplied `fulfilled: true` flag.
 *
 * An approval is narrow on purpose. It names the obligation, the subject, the ACTION and
 * the RECORD (draw) it allows, the window it is valid in, an evidence reference (a ticket
 * or case id - NO PHI) and a nonce. It counts only when its reviewer is one the caller
 * authorizes, and services accept each approval once (by reviewer and nonce), so it cannot
 * be replayed for another action, another record, later, or twice (threat model T-26).
 * It is signed by the reviewer and BOUND INTO the attestation core, so the actor's own
 * signature also covers it and it cannot be swapped after issuance.
 */
export interface SignedApproval {
  /** the obligation id this approval discharges (e.g. "obl.breakglass-review"). */
  obligationId: string;
  /** reviewer DID (the authority that approved). */
  reviewer: string;
  /** patient/subject DID this approval is about - must match the attestation subject. */
  subject: string;
  /** the one action this approval allows - must match the attestation action. */
  action: ActionVerb;
  /** the one record (Midnight draw id) this approval allows - must match the attestation resource. */
  drawId: number;
  /** pointer to the review record (ticket id, case ref). MUST NOT contain PHI. */
  evidenceRef: string;
  /** RFC3339 time the reviewer approved. The approval is not valid before it. */
  approvedAt: string;
  /** RFC3339 time the approval stops being valid. Must be after `approvedAt`. */
  expiresAt: string;
  /** unique value per approval, covered by `sig`; services refuse a reviewer+nonce seen before. */
  nonce: string;
  /** compact JWS by the reviewer over the canonical approval body (minus sig). */
  sig: string;
}

/** A `SignedApproval` without its `sig`: the fields the reviewer signs. */
export type ApprovalBody = Omit<SignedApproval, 'sig'>;

/**
 * Who may approve. A set of reviewer DIDs, or a function for a live directory (for example
 * your staff table). Approvals from anyone else never discharge an obligation. Human-review
 * obligations need humans: never list, or return true for, an agent or service identity.
 * A DID does not say what kind of party holds it, so this list is where that is decided.
 */
export type ReviewerAuthority =
  | ReadonlySet<string>
  | ((reviewerDid: string, obligationId: string) => boolean | Promise<boolean>);

async function isAuthorizedReviewer(who: ReviewerAuthority, reviewer: string, obligationId: string): Promise<boolean> {
  if (typeof who === 'function') return (await who(reviewer, obligationId)) === true;
  return who.has(reviewer);
}

/** Returns `a` without its `sig` field: the body whose canonical bytes the reviewer signs. */
export function approvalSigningBody(a: SignedApproval | ApprovalBody): ApprovalBody {
  const { sig: _sig, ...body } = a as SignedApproval;
  return body;
}

/**
 * Signs the canonical bytes of `body` with `reviewer` and returns the body plus the compact JWS as
 * `sig`. The signer's `kid` must belong to `body.reviewer`, or `verifyApproval` rejects the result.
 */
export async function signApproval(body: ApprovalBody, reviewer: Signer): Promise<SignedApproval> {
  const sig = await reviewer.signPayload(canonicalBytes(body));
  return { ...body, sig };
}

/**
 * What `verifyApproval` and `isObligationApproved` check an approval against: the use it is
 * being put to (obligation, subject, actor, action, record, time) and who may approve.
 */
export interface ApprovalCheck {
  /** the obligation this approval must discharge. */
  obligationId: string;
  /** the subject the approval must be bound to (the attestation subject). */
  subject: string;
  /** the actor requesting access - a reviewer may not approve their own access. */
  actorDid: string;
  /** the action being performed; the approval must name the same one. */
  action: ActionVerb;
  /** the record (draw id) acted on; the approval must name the same one. */
  drawId: number;
  /** when the approval is used: the attestation's issuedAt, or now at issuance. */
  at: Date;
  /** only these reviewers count. Required: without it no approval is accepted. */
  authorizedReviewers: ReviewerAuthority | undefined;
  /** tolerated clock difference at the edges of the validity window. Default 60. */
  clockSkewSeconds?: number;
  /** if provided, reject approvals older than this many seconds at `at`. */
  maxAgeSeconds?: number;
  /** if provided, reject approvals whose window (expiresAt - approvedAt) is longer. */
  maxLifetimeSeconds?: number;
}

const ACTIONS: ReadonlySet<string> = new Set<ActionVerb>(['read', 'write', 'grant', 'revoke', 'derive']);
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const time = (s: unknown): number => (typeof s === 'string' && RFC3339.test(s) ? Date.parse(s) : Number.NaN);

/**
 * Verify a single signed approval against the use it is being put to.
 * Fails closed on any mismatch. Deterministic and offline: needs only the
 * reviewer's public key from the resolver. It does not track reuse; services do
 * that with an `ApprovalNonceStore`.
 */
export async function verifyApproval(
  a: SignedApproval,
  resolver: DidResolver,
  check: ApprovalCheck,
): Promise<{ ok: boolean; reason?: string }> {
  if (!a || typeof a.sig !== 'string' || a.sig.length === 0) return { ok: false, reason: 'approval is unsigned' };
  if (a.obligationId !== check.obligationId) return { ok: false, reason: `approval is for obligation ${a.obligationId}, not ${check.obligationId}` };
  if (a.subject !== check.subject) return { ok: false, reason: `approval subject ${a.subject} != attestation subject ${check.subject}` };
  if (typeof a.action !== 'string' || !ACTIONS.has(a.action)) return { ok: false, reason: 'approval does not name a valid action' };
  if (a.action !== check.action) return { ok: false, reason: `approval is for action ${a.action}, not ${check.action}` };
  if (!Number.isSafeInteger(a.drawId)) return { ok: false, reason: 'approval does not name a record (drawId)' };
  if (a.drawId !== check.drawId) return { ok: false, reason: `approval is for draw ${a.drawId}, not ${check.drawId}` };
  if (typeof a.nonce !== 'string' || a.nonce.length === 0) return { ok: false, reason: 'approval has no nonce' };
  if (a.reviewer === check.actorDid) return { ok: false, reason: 'reviewer cannot approve their own access (self-approval)' };
  if (!check.authorizedReviewers) {
    return { ok: false, reason: 'no authorized reviewers configured, so no approval can be accepted' };
  }
  if (!(await isAuthorizedReviewer(check.authorizedReviewers, a.reviewer, a.obligationId))) {
    return { ok: false, reason: `reviewer ${a.reviewer} is not an authorized approver` };
  }

  const approvedAt = time(a.approvedAt);
  const expiresAt = time(a.expiresAt);
  if (Number.isNaN(approvedAt)) return { ok: false, reason: 'approval approvedAt is not a valid time' };
  if (Number.isNaN(expiresAt)) return { ok: false, reason: 'approval expiresAt is not a valid time' };
  if (expiresAt <= approvedAt) return { ok: false, reason: 'approval expiresAt must be after approvedAt' };
  if (check.maxLifetimeSeconds !== undefined && expiresAt - approvedAt > check.maxLifetimeSeconds * 1000) {
    return { ok: false, reason: `approval is valid for longer than ${check.maxLifetimeSeconds}s` };
  }
  const at = check.at.getTime();
  const skew = (check.clockSkewSeconds ?? 60) * 1000;
  if (Number.isNaN(at)) return { ok: false, reason: 'approval use time is not a valid time' };
  if (at + skew < approvedAt) return { ok: false, reason: 'approval was used before it was given' };
  if (at - skew > expiresAt) return { ok: false, reason: 'approval had expired when it was used' };
  if (check.maxAgeSeconds !== undefined && at - approvedAt > check.maxAgeSeconds * 1000) {
    return { ok: false, reason: 'approval is stale (outside freshness window)' };
  }

  let kid: string;
  try {
    kid = decodeCompact(a.sig).header.kid;
  } catch (e) {
    return { ok: false, reason: `approval sig decode: ${(e as Error).message}` };
  }
  const controller = kid.includes('#') ? kid.slice(0, kid.indexOf('#')) : kid;
  if (controller !== a.reviewer) {
    return { ok: false, reason: `approval signed by ${controller}, not reviewer ${a.reviewer}` };
  }

  // The signed payload must equal the canonical approval body.
  const parts = decodeCompact(a.sig);
  const expected = canonicalBytes(approvalSigningBody(a));
  if (!parts.payload.equals(expected)) {
    return { ok: false, reason: 'approval signature payload does not match approval body' };
  }
  const key: KeyObject | null = await resolver.resolveKey(kid);
  if (!key) return { ok: false, reason: `cannot resolve reviewer key ${kid}` };
  const v = verifyCompact(a.sig, key);
  if (!v.ok) return { ok: false, reason: v.reason ?? 'approval signature invalid' };
  return { ok: true };
}

/** True iff `approvals` contains a valid approval discharging `check.obligationId`. */
export async function isObligationApproved(
  approvals: SignedApproval[] | undefined,
  resolver: DidResolver,
  check: ApprovalCheck,
): Promise<boolean> {
  for (const a of approvals ?? []) {
    if (a.obligationId !== check.obligationId) continue;
    const v = await verifyApproval(a, resolver, check);
    if (v.ok) return true;
  }
  return false;
}

/**
 * Remembers which approvals were used, so each is accepted once. `consume` must be atomic:
 * of two concurrent calls with the same key, exactly one returns true. Services run in one
 * process can use `InMemoryApprovalNonceStore`; several instances, or one that restarts,
 * need a shared durable store (for example a database table with a unique key).
 */
export interface ApprovalNonceStore {
  /** Marks `key` used until `expiresAt`. Returns false if it was already used. */
  consume(key: string, expiresAt: string): boolean | Promise<boolean>;
}

/** Process-local `ApprovalNonceStore`. Forgets keys once their approval has expired. */
export class InMemoryApprovalNonceStore implements ApprovalNonceStore {
  readonly #used = new Map<string, number>();
  readonly #clock: () => Date;
  constructor(clock: () => Date = () => new Date()) {
    this.#clock = clock;
  }
  consume(key: string, expiresAt: string): boolean {
    const now = this.#clock().getTime();
    // An entry is kept for a day past its expiry, more than any clock skew, then dropped.
    for (const [k, until] of this.#used) if (until + 86_400_000 < now) this.#used.delete(k);
    if (this.#used.has(key)) return false;
    const until = Date.parse(expiresAt);
    this.#used.set(key, Number.isNaN(until) ? Number.MAX_SAFE_INTEGER : until);
    return true;
  }
}

/** The key an approval is remembered by: its reviewer and nonce. */
export function approvalNonceKey(a: Pick<SignedApproval, 'reviewer' | 'nonce'>): string {
  return `${a.reviewer}\n${a.nonce}`;
}

/**
 * Options for `resolveDischargedObligations`. Each approval is checked against its own
 * `obligationId`; the remaining fields apply to every approval as in `ApprovalCheck`.
 */
export interface ResolveApprovalsOpts {
  subject: string;
  actorDid: string;
  action: ActionVerb;
  drawId: number;
  at: Date;
  authorizedReviewers: ReviewerAuthority | undefined;
  clockSkewSeconds?: number;
  maxAgeSeconds?: number;
  maxLifetimeSeconds?: number;
  /**
   * When the actor is the data subject performing a self-mutation (seal/grant/revoke
   * on their own record), the service may discharge `obl.human-approval` internally.
   * Callers never supply obligation id strings - this is not a caller claim.
   */
  selfAction?: boolean;
}

/**
 * Resolve which human-review obligations are discharged for issuance.
 * ONLY reviewer-signed evidence counts (plus an optional service-controlled
 * self-action discharge). Caller-supplied obligation id strings are never accepted.
 * Fail-closed: any invalid signed approval rejects the whole set. This does not mark
 * the approvals used; call `consumeApprovals` once the action is permitted.
 */
export async function resolveDischargedObligations(
  signed: SignedApproval[] | undefined,
  resolver: DidResolver,
  opts: ResolveApprovalsOpts,
): Promise<{ obligationIds: string[]; approvals: SignedApproval[] }> {
  const approvals: SignedApproval[] = [];
  const obligationIds: string[] = [];
  const seen = new Set<string>();
  for (const a of signed ?? []) {
    const v = await verifyApproval(a, resolver, {
      obligationId: a.obligationId,
      subject: opts.subject,
      actorDid: opts.actorDid,
      action: opts.action,
      drawId: opts.drawId,
      at: opts.at,
      authorizedReviewers: opts.authorizedReviewers,
      ...(opts.clockSkewSeconds !== undefined ? { clockSkewSeconds: opts.clockSkewSeconds } : {}),
      ...(opts.maxAgeSeconds !== undefined ? { maxAgeSeconds: opts.maxAgeSeconds } : {}),
      ...(opts.maxLifetimeSeconds !== undefined ? { maxLifetimeSeconds: opts.maxLifetimeSeconds } : {}),
    });
    if (!v.ok) {
      throw new Error(`invalid signed approval for ${a.obligationId}: ${v.reason}`);
    }
    const key = approvalNonceKey(a);
    if (seen.has(key)) throw new Error(`invalid signed approval for ${a.obligationId}: the same approval was passed twice`);
    seen.add(key);
    approvals.push(a);
    if (!obligationIds.includes(a.obligationId)) obligationIds.push(a.obligationId);
  }
  if (opts.selfAction && opts.actorDid === opts.subject && !obligationIds.includes('obl.human-approval')) {
    obligationIds.push('obl.human-approval');
  }
  return { obligationIds, approvals };
}

/**
 * Marks verified approvals used. Call it after the action is permitted and before it takes
 * effect. Throws if any approval was used before; approvals marked before that one stay used,
 * which fails closed.
 */
export async function consumeApprovals(approvals: SignedApproval[], store: ApprovalNonceStore): Promise<void> {
  for (const a of approvals) {
    if (!(await store.consume(approvalNonceKey(a), a.expiresAt))) {
      throw new Error(`approval ${a.nonce} from ${a.reviewer} was already used`);
    }
  }
}
