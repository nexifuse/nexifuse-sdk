import { type KeyObject } from 'node:crypto';
import type { Signer } from '../crypto/signer.js';
import { canonicalBytes } from '../crypto/canonical.js';
import { verifyCompact, decodeCompact } from '../crypto/jws.js';
import type { DidResolver } from '../identity/did.js';

/**
 * Signed approval evidence. A policy obligation that requires human review -
 * high-risk write approval, or a break-glass post-hoc review - is discharged ONLY
 * by a reviewer's SIGNATURE, never by a caller-supplied `fulfilled: true` flag.
 *
 * The approval names the obligation, the subject it concerns, an evidence reference
 * (a ticket / case id - NO PHI), a timestamp, and a nonce. It is signed by the reviewer's
 * key and BOUND INTO the attestation core, so the actor's own signature also covers it
 * and it cannot be swapped after issuance. It does not name the action or record, and no
 * nonce is checked for reuse yet, so one approval can discharge later actions on the
 * same subject (threat model T-26).
 */
export interface SignedApproval {
  /** the obligation id this approval discharges (e.g. "obl.breakglass-review"). */
  obligationId: string;
  /** reviewer DID (the authority that approved). */
  reviewer: string;
  /** patient/subject DID this approval is about - must match the attestation subject. */
  subject: string;
  /** pointer to the review record (ticket id, case ref). MUST NOT contain PHI. */
  evidenceRef: string;
  /** RFC3339 time the reviewer approved. */
  approvedAt: string;
  /** unique per-approval value, covered by `sig`; not yet checked for reuse (T-26). */
  nonce: string;
  /** compact JWS by the reviewer over the canonical approval body (minus sig). */
  sig: string;
}

/** A `SignedApproval` without its `sig`: the fields the reviewer signs. */
export type ApprovalBody = Omit<SignedApproval, 'sig'>;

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
 * What `verifyApproval` and `isObligationApproved` check an approval against. `now` defaults to
 * the current time and is used only when `maxAgeSeconds` is set.
 */
export interface ApprovalCheck {
  /** the obligation this approval must discharge. */
  obligationId: string;
  /** the subject the approval must be bound to (the attestation subject). */
  subject: string;
  /** the actor requesting access - a reviewer may not approve their own access. */
  actorDid: string;
  /** if provided, only these reviewer DIDs are accepted as authorities. */
  authorizedReviewers?: Set<string>;
  /** if provided, reject approvals older than this many seconds (freshness). */
  maxAgeSeconds?: number;
  now?: Date;
}

/**
 * Verify a single signed approval against what it is supposed to discharge.
 * Fails closed on any mismatch. Deterministic and offline: needs only the
 * reviewer's public key from the resolver.
 */
export async function verifyApproval(
  a: SignedApproval,
  resolver: DidResolver,
  check: ApprovalCheck,
): Promise<{ ok: boolean; reason?: string }> {
  if (!a || typeof a.sig !== 'string' || a.sig.length === 0) return { ok: false, reason: 'approval is unsigned' };
  if (a.obligationId !== check.obligationId) return { ok: false, reason: `approval is for obligation ${a.obligationId}, not ${check.obligationId}` };
  if (a.subject !== check.subject) return { ok: false, reason: `approval subject ${a.subject} != attestation subject ${check.subject}` };
  if (a.reviewer === check.actorDid) return { ok: false, reason: 'reviewer cannot approve their own access (self-approval)' };
  if (check.authorizedReviewers && !check.authorizedReviewers.has(a.reviewer)) {
    return { ok: false, reason: `reviewer ${a.reviewer} is not an authorized approver` };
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

  if (check.maxAgeSeconds !== undefined) {
    const now = (check.now ?? new Date()).getTime();
    const approvedAt = Date.parse(a.approvedAt);
    if (Number.isNaN(approvedAt)) return { ok: false, reason: 'approval approvedAt is not a valid time' };
    if (now - approvedAt > check.maxAgeSeconds * 1000) return { ok: false, reason: 'approval is stale (outside freshness window)' };
  }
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
 * Options for `resolveDischargedObligations`. Each approval is checked against its own
 * `obligationId`; the remaining fields apply to every approval as in `ApprovalCheck`.
 */
export interface ResolveApprovalsOpts {
  subject: string;
  actorDid: string;
  authorizedReviewers?: Set<string>;
  maxAgeSeconds?: number;
  now?: Date;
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
 * Fail-closed: any invalid signed approval rejects the whole set.
 */
export async function resolveDischargedObligations(
  signed: SignedApproval[] | undefined,
  resolver: DidResolver,
  opts: ResolveApprovalsOpts,
): Promise<{ obligationIds: string[]; approvals: SignedApproval[] }> {
  const approvals: SignedApproval[] = [];
  const obligationIds: string[] = [];
  for (const a of signed ?? []) {
    const v = await verifyApproval(a, resolver, {
      obligationId: a.obligationId,
      subject: opts.subject,
      actorDid: opts.actorDid,
      ...(opts.authorizedReviewers ? { authorizedReviewers: opts.authorizedReviewers } : {}),
      ...(opts.maxAgeSeconds !== undefined ? { maxAgeSeconds: opts.maxAgeSeconds } : {}),
      ...(opts.now ? { now: opts.now } : {}),
    });
    if (!v.ok) {
      throw new Error(`invalid signed approval for ${a.obligationId}: ${v.reason}`);
    }
    approvals.push(a);
    if (!obligationIds.includes(a.obligationId)) obligationIds.push(a.obligationId);
  }
  if (opts.selfAction && opts.actorDid === opts.subject && !obligationIds.includes('obl.human-approval')) {
    obligationIds.push('obl.human-approval');
  }
  return { obligationIds, approvals };
}
