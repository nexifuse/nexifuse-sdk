import {
  type Attestation,
  toCore,
  validateShape,
} from '../schema/attestation.js';
import { hashRefOf } from '../crypto/hash.js';
import { canonicalBytes } from '../crypto/canonical.js';
import { decodeCompact, verifyCompact } from '../crypto/jws.js';
import type { DidResolver } from '../identity/did.js';
import { computeEntryHash, type LogEntry, verifyChain } from '../log/hashchain.js';
import {
  type Grant,
  type GrantStore,
  grantValidAt,
  verifyGrantSig,
} from '../consent/grant.js';
import { verifyApproval, type ReviewerAuthority } from '../consent/approval.js';
import { evaluatePolicy, type PolicyRegistry } from '../policy/policy.js';
import { verifyAnchorStructure, type AnchorVerifier } from '../anchor/anchor.js';

/**
 * One named result within a `Verdict`. A failed `required` check makes the verdict `deny`;
 * `optional` checks are informational.
 */
export interface Check {
  name: string;
  ok: boolean;
  /** required checks gate the verdict; optional checks are informational. */
  severity: 'required' | 'optional';
  reason?: string | undefined;
}

/**
 * Result of `verify()`. `ok` is true, and `decision` is `permit`, only when every `required`
 * check passed. `checks` lists results in the order they ran; `reasons` holds "name: reason"
 * for failed checks, optional ones included. A shape failure ends verification at that check.
 */
export interface Verdict {
  ok: boolean;
  /** convenience alias for verdict.ok mapped to a decision word. */
  decision: 'permit' | 'deny';
  checks: Check[];
  reasons: string[];
}

/**
 * What `verify()` checks a receipt against; only `didResolver` is required. Without `logSegment`
 * the log check is self-consistency only, and without `policies` the policy is not re-evaluated.
 * Consent fails with no `grant`/`grants` unless the actor is the patient acting on their own
 * record, or it is break-glass.
 * A human-review obligation (break-glass, high-risk action) is discharged only by an approval
 * from one of `authorizedReviewers`; without that list such receipts do not verify.
 * `now` defaults to the wall clock and `clockSkewSeconds` to 60.
 */
export interface VerificationContext {
  didResolver: DidResolver;
  /** consent evidence: either a store to look up by grantRef, or the grant itself. */
  grants?: GrantStore | undefined;
  grant?: Grant | undefined;
  policies?: PolicyRegistry | undefined;
  /** a contiguous slice of the issuer's log proving inclusion + chain integrity. */
  logSegment?: LogEntry[] | undefined;
  /** optional: confirm a batched root was actually notarized externally. */
  anchorVerifier?: AnchorVerifier | undefined;
  /** policy may demand a cross-org anchor be present. */
  requireAnchor?: boolean | undefined;
  /** unsigned (non-patient-signed) grants are rejected unless explicitly allowed. */
  allowUnsignedGrants?: boolean | undefined;
  /**
   * the reviewers whose signed approvals discharge human-review obligations. Required to
   * verify any receipt that needs a reviewer's approval: an approval proves only who signed
   * it, so the verifier must say whom it trusts to approve.
   */
  authorizedReviewers?: ReviewerAuthority | undefined;
  /** reject signed approvals more than this many seconds old when the receipt was issued. */
  approvalMaxAgeSeconds?: number | undefined;
  now?: Date | undefined;
  clockSkewSeconds?: number | undefined;
}

const isSubset = (a: string[], b: string[]): boolean => a.every((x) => b.includes(x));

/**
 * Self-access is the data owner acting on their own record. Matching DIDs alone is not
 * enough: an agent or service that names itself as the subject is not the patient.
 */
function isPatientSelfAccess(att: Attestation): boolean {
  return att.actor.did === att.subject && att.actor.role === 'PATIENT' && att.actor.kind === 'human';
}

/**
 * verify(attestation, ctx) -> structured verdict. Deterministic and offline-capable:
 * the default path needs no network. Checks run IN ORDER and FAIL CLOSED. Every
 * check returns pass/fail + reason - reviewers and agents consume the verdict, not
 * a bare boolean. Algorithm mirrors brief §2.2.
 */
export async function verify(att: Attestation, ctx: VerificationContext): Promise<Verdict> {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, severity: 'required' | 'optional', reason?: string) =>
    checks.push({ name, ok, severity, reason });

  // ---- 1. Shape & signature (authenticity + non-repudiation) ----
  const shapeIssues = validateShape(att);
  if (shapeIssues.length > 0) {
    add('shape', false, 'required', shapeIssues.map((i) => `${i.path}: ${i.message}`).join('; '));
    return finalize(checks);
  }
  add('shape', true, 'required');

  const core = toCore(att);
  const coreBytes = canonicalBytes(core);
  try {
    const parts = decodeCompact(att.proof.actorSig);
    const header = parts.header;
    const controller = header.kid.includes('#') ? header.kid.slice(0, header.kid.indexOf('#')) : header.kid;
    if (controller !== att.actor.did) {
      add('signature', false, 'required', `signed by ${controller}, not actor ${att.actor.did}`);
    } else {
      const key = await ctx.didResolver.resolveKey(header.kid);
      if (!key) {
        add('signature', false, 'required', `cannot resolve actor key ${header.kid}`);
      } else {
        if (!parts.payload.equals(coreBytes)) {
          add('signature', false, 'required', 'signature payload does not match attestation core');
        } else {
          const v = verifyCompact(att.proof.actorSig, key);
          add('signature', v.ok, 'required', v.ok ? undefined : v.reason);
        }
      }
    }
  } catch (e) {
    add('signature', false, 'required', `signature error: ${(e as Error).message}`);
  }

  // ---- 2. Log inclusion (tamper-evidence, local, no chain) ----
  const coreHash = hashRefOf(core);
  const recomputed = computeEntryHash({
    logId: att.proof.log.logId,
    seq: att.proof.log.seq,
    prevHash: att.proof.log.prevHash,
    attId: att.id,
    coreHash,
    actorSig: att.proof.actorSig,
  });
  if (recomputed !== att.proof.log.entryHash) {
    add('log-inclusion', false, 'required', `entryHash does not commit to this core/sig (recomputed ${recomputed})`);
  } else if (ctx.logSegment && ctx.logSegment.length > 0) {
    // Strong form: prove the entry is actually present and the chain is intact.
    const present = ctx.logSegment.find((e) => e.seq === att.proof.log.seq);
    if (!present) {
      add('log-inclusion', false, 'required', `seq ${att.proof.log.seq} not found in provided log segment`);
    } else if (present.entryHash !== att.proof.log.entryHash) {
      add('log-inclusion', false, 'required', 'log segment entry hash differs from attestation');
    } else {
      // Verify the whole segment with the canonical chain walker. Do NOT reimplement
      // this loop: verifyChain starts at prev=null, so entry[0] is checked against
      // GENESIS_PREV and its entryHash is recomputed from its body. An inline walk
      // starting at i=1 silently skips entry[0] — a forged first entry would pass.
      const chain = verifyChain(ctx.logSegment);
      add(
        'log-inclusion',
        chain.ok,
        'required',
        chain.ok ? 'present and chained' : `broken at seq ${chain.brokenAt}: ${chain.reason}`,
      );
    }
  } else {
    // Self-consistent: entryHash correctly commits to prevHash+core+sig. Full
    // chain-presence requires the issuer log segment (provide ctx.logSegment).
    add('log-inclusion', true, 'required', 'entryHash self-consistent (chain segment not provided)');
  }

  // ---- 3. Anchor - TWO INDEPENDENT FACTS, reported separately ----
  //   (a) merkle-inclusion:     the entry hash sits under the claimed root (local math).
  //   (b) anchor-notarization:  that root is actually committed at the external witness.
  // In STRICT mode (requireAnchor) an attestation passes ONLY when a verifier confirms
  // the root. A valid Merkle proof alone never satisfies strict anchoring - inclusion
  // under an unwitnessed root proves nothing about external immutability.
  const strict = ctx.requireAnchor === true;
  if (att.proof.anchor) {
    const struct = verifyAnchorStructure(att.proof.log.entryHash, att.proof.anchor);
    // Inclusion is a claimed proof; if it is malformed/wrong that is always a hard fail.
    add('merkle-inclusion', struct.ok, 'required', struct.ok ? 'entry included under anchored root' : struct.reason);

    const decoded = att.proof.anchor;
    if (ctx.anchorVerifier) {
      // A verifier was supplied: its verdict is BINDING (required), strict or not.
      const notarized = struct.ok
        ? await ctx.anchorVerifier.isNotarized(decoded.network, decoded.root, decoded.inclusion)
        : false;
      add('anchor-notarization', notarized, 'required',
        notarized ? `root notarized on ${decoded.network}` : 'root not confirmed at external witness');
    } else if (strict) {
      // Strict mode demands external confirmation but none is possible -> fail closed.
      add('anchor-notarization', false, 'required',
        'strict anchoring requires external confirmation but no anchorVerifier was provided');
    } else {
      add('anchor-notarization', true, 'optional',
        'external notarization not checked (no verifier; not required in this trust domain)');
    }
  } else if (strict) {
    add('merkle-inclusion', false, 'required', 'strict anchoring required but no anchor is present');
    add('anchor-notarization', false, 'required', 'strict anchoring required but no anchor is present');
  } else {
    add('anchor-notarization', true, 'optional', 'no anchor (not required within this trust domain)');
  }

  // ---- 4. Consent (valid at issuedAt) ----
  // Self-access: the data owner acting on their OWN record is self-consented - no
  // third-party grant is required (HIPAA patient-access). Their signature already
  // proves it is really them. This covers write/grant/revoke by the owner and a
  // patient reading their own data. The actor must be the patient: matching DIDs
  // alone would let an agent receipt that names itself as subject skip consent.
  // Break-glass: emergency access where the patient could not consent, so there is no
  // third-party grant to check. It is accepted ONLY when the policy's human-review
  // obligation was actually discharged; an unreviewed emergency access never verifies.
  // (Step 7 independently re-checks that every obligation is fulfilled.)
  const isBreakGlass = att.consent.method === 'break-glass';
  // Human-review obligations (break-glass AND obl.human-approval) are discharged ONLY by
  // a reviewer's SIGNATURE bound into the attestation - never by a caller-set
  // `fulfilled: true`. Self-mutations (the patient acting on write/grant/revoke for
  // their own record) are the one exception for human-approval: the subject's own
  // signature on the receipt is the approval of their own action (issuance mirrors
  // this; break-glass is never self).
  const isHumanReviewObl = (id: string) => /break-?glass/i.test(id) || /human-approval/i.test(id);
  const humanReviewObligationIds = att.policy.obligations
    .filter((o) => isHumanReviewObl(o.id))
    .map((o) => o.id);
  // An approval counts only for this receipt's subject, action and record, from an
  // authorized reviewer other than the actor, inside its validity window at issuedAt.
  const signedReviewApprovals = new Set<string>();
  const approvalProblems = new Map<string, string>();
  for (const oblId of humanReviewObligationIds) {
    let why = 'no signed approval';
    for (const ap of att.approvals ?? []) {
      if (ap.obligationId !== oblId) continue;
      const v = await verifyApproval(ap, ctx.didResolver, {
        obligationId: oblId,
        subject: att.subject,
        actorDid: att.actor.did,
        action: att.action,
        drawId: att.resource.drawId,
        at: new Date(att.time.issuedAt),
        authorizedReviewers: ctx.authorizedReviewers,
        clockSkewSeconds: ctx.clockSkewSeconds ?? 60,
        ...(ctx.approvalMaxAgeSeconds !== undefined ? { maxAgeSeconds: ctx.approvalMaxAgeSeconds } : {}),
      });
      if (v.ok) { signedReviewApprovals.add(oblId); break; }
      why = v.reason ?? 'invalid approval';
    }
    if (!signedReviewApprovals.has(oblId)) approvalProblems.set(oblId, why);
  }
  const approvalWhy = (ids: string[]) =>
    ids.filter((id) => approvalProblems.has(id)).map((id) => `${id}: ${approvalProblems.get(id)}`).join('; ');
  const selfMutation =
    isPatientSelfAccess(att) &&
    (att.action === 'write' || att.action === 'grant' || att.action === 'revoke');
  if (selfMutation) {
    for (const id of humanReviewObligationIds) {
      if (/human-approval/i.test(id)) { signedReviewApprovals.add(id); approvalProblems.delete(id); }
    }
  }
  const bgObligationIds = humanReviewObligationIds.filter((id) => /break-?glass/i.test(id));
  const reviewDischarged = bgObligationIds.length > 0 && bgObligationIds.every((id) => signedReviewApprovals.has(id));
  if (isBreakGlass && reviewDischarged) {
    add('consent', true, 'required', 'break-glass (emergency access, human review discharged)');
    const bgScope: string[] = [];
    if (att.resource.fhir && !isSubset(att.resource.fhir, att.scope.fhir)) {
      bgScope.push('resource fhir types exceed declared scope');
    }
    if (att.scope.minimumNecessary !== true) bgScope.push('minimumNecessary must be asserted true');
    add('scope', bgScope.length === 0, 'required', bgScope.length ? bgScope.join('; ') : undefined);
  } else if (isBreakGlass) {
    const why = bgObligationIds.length === 0
      ? 'break-glass access with no review obligation attached by policy'
      : `break-glass access without valid reviewer-signed approval evidence (${approvalWhy(bgObligationIds)})`;
    add('consent', false, 'required', why);
    add('scope', false, 'required', 'not evaluated: break-glass consent failed');
  } else if (att.actor.did === att.subject) {
    if (!isPatientSelfAccess(att)) {
      add('consent', false, 'required', 'self-access requires the patient actor');
      add('scope', false, 'required', 'not evaluated: consent failed');
    } else {
      add('consent', true, 'required', 'self-access (actor is the data subject)');
      const scopeProblems: string[] = [];
      if (att.resource.fhir && !isSubset(att.resource.fhir, att.scope.fhir)) {
        scopeProblems.push('resource fhir types exceed declared scope');
      }
      if (att.scope.minimumNecessary !== true) scopeProblems.push('minimumNecessary must be asserted true');
      add('scope', scopeProblems.length === 0, 'required', scopeProblems.length ? scopeProblems.join('; ') : undefined);
    }
  } else {
  const grant = await resolveGrant(att, ctx);
  if (!grant) {
    add('consent', false, 'required', `grant ${att.consent.grantRef} not available`);
  } else {
    const problems: string[] = [];
    if (grant.grantRef !== att.consent.grantRef) problems.push('grantRef mismatch');
    if (grant.subject !== att.subject) problems.push(`grant subject ${grant.subject} ≠ attestation subject ${att.subject}`);
    if (grant.grantee !== att.actor.did) problems.push(`grant grantee ${grant.grantee} ≠ actor ${att.actor.did}`);
    if (grant.resource.drawId !== att.resource.drawId) problems.push('grant drawId mismatch');
    if (!grant.purpose.includes(att.purpose)) problems.push(`purpose ${att.purpose} not authorized by grant`);

    if (grant.proof?.sig) {
      const gv = await verifyGrantSig(grant, ctx.didResolver);
      if (!gv.ok) problems.push(`grant signature: ${gv.reason}`);
    } else if (!ctx.allowUnsignedGrants) {
      problems.push('grant is not patient-signed (set allowUnsignedGrants to accept)');
    }

    const valid = grantValidAt(grant, att.time.issuedAt);
    if (!valid.ok) problems.push(`grant invalid at issuedAt: ${valid.reason}`);

    add('consent', problems.length === 0, 'required', problems.length ? problems.join('; ') : undefined);

    // ---- 5. Scope (⊆ grant; minimum-necessary) ----
    const scopeProblems: string[] = [];
    if (!isSubset(att.scope.fhir, grant.scope.fhir)) {
      scopeProblems.push(`requested scope [${att.scope.fhir.join(", ")}] exceeds grant [${grant.scope.fhir.join(", ")}]`);
    }
    if (att.resource.fhir && !isSubset(att.resource.fhir, att.scope.fhir)) {
      scopeProblems.push('resource fhir types exceed declared scope');
    }
    if (att.scope.minimumNecessary !== true) {
      scopeProblems.push('minimumNecessary must be asserted true');
    }
    add('scope', scopeProblems.length === 0, 'required', scopeProblems.length ? scopeProblems.join('; ') : undefined);
  }
  }

  // ---- 6. Freshness (internal ordering with skew) ----
  const skewMs = (ctx.clockSkewSeconds ?? 60) * 1000;
  const nb = Date.parse(att.time.notBefore);
  const ia = Date.parse(att.time.issuedAt);
  const ex = Date.parse(att.time.expiresAt);
  const orderOk = nb - skewMs <= ia && ia <= ex + skewMs && nb <= ex + skewMs;
  add('freshness', orderOk, 'required', orderOk ? undefined : 'time window inconsistent (notBefore ≤ issuedAt ≤ expiresAt violated)');
  // informational: is it currently within its validity window?
  const now = (ctx.now ?? new Date()).getTime();
  const active = now + skewMs >= nb && now - skewMs <= ex;
  add('currently-active', active, 'optional', active ? undefined : 'attestation is outside its validity window now (still a valid historical fact)');

  // ---- 7. Policy (RE-EVALUATE; never trust the signed decision) ----
  // A signed `decision: permit` only proves the issuer *claimed* permit. We reload
  // the exact policy@version the receipt references and re-run it against the SIGNED
  // actor/action/purpose/method, then compare. A receipt cannot grant itself access
  // the policy would deny, nor drop an obligation the policy attaches.
  const policyProblems: string[] = [];
  if (att.policy.decision !== 'permit') policyProblems.push(`policy decision is ${att.policy.decision}`);
  const unfulfilled = att.policy.obligations.filter((o) => !o.fulfilled);
  if (unfulfilled.length > 0) policyProblems.push(`unfulfilled obligations: ${unfulfilled.map((o) => o.id).join(', ')}`);
  // A fulfilled FLAG on a human-review obligation is not evidence. Require signed
  // approval (or self-mutation discharge for human-approval) even when policies are omitted.
  for (const o of att.policy.obligations) {
    if (o.fulfilled && isHumanReviewObl(o.id) && !signedReviewApprovals.has(o.id)) {
      policyProblems.push(
        `obligation ${o.id} marked fulfilled without valid reviewer-signed approval evidence (${approvalWhy([o.id])})`,
      );
    }
  }

  if (ctx.policies) {
    const known = ctx.policies.get(att.policy.id, att.policy.version);
    if (!known) {
      // Fail closed: we were asked to check policy but cannot load the referenced one.
      policyProblems.push(`unknown policy ${att.policy.id}@${att.policy.version} (cannot re-evaluate; fail closed)`);
    } else {
      // Re-run the engine on the signed inputs. A human-review obligation counts as
      // approved ONLY when backed by valid signed evidence (signedReviewApprovals), so a
      // forged `fulfilled: true` cannot manufacture a permit in re-evaluation either.
      const claimedApprovals = att.policy.obligations
        .filter((o) => o.fulfilled)
        .map((o) => o.id)
        .filter((id) => !isHumanReviewObl(id) || signedReviewApprovals.has(id));
      const reEval = evaluatePolicy(known, {
        role: att.actor.role,
        action: att.action,
        purpose: att.purpose,
        method: att.consent.method,
        approvals: claimedApprovals,
      });
      if (reEval.decision !== 'permit') {
        policyProblems.push(`re-evaluation denies: ${reEval.reasons.join('; ')}`);
      }
      // The obligation SET the policy attaches must match the receipt's exactly -
      // neither dropped (weakening) nor invented (masking a different decision).
      const reqSet = new Set(reEval.obligations.map((o) => o.id));
      const claimedSet = new Set(att.policy.obligations.map((o) => o.id));
      const missing = [...reqSet].filter((id) => !claimedSet.has(id));
      const extra = [...claimedSet].filter((id) => !reqSet.has(id));
      if (missing.length) policyProblems.push(`receipt omits policy obligations: ${missing.join(', ')}`);
      if (extra.length) policyProblems.push(`receipt claims obligations the policy did not attach: ${extra.join(', ')}`);
      // Every obligation the policy still marks unfulfilled (given claimed approvals) blocks.
      const reBlocking = reEval.obligations.filter((o) => !o.fulfilled).map((o) => o.id);
      if (reBlocking.length) policyProblems.push(`policy obligations not discharged: ${reBlocking.join(', ')}`);
    }
  }
  add('policy', policyProblems.length === 0, 'required', policyProblems.length ? policyProblems.join('; ') : undefined);

  return finalize(checks);
}

async function resolveGrant(att: Attestation, ctx: VerificationContext): Promise<Grant | null> {
  if (ctx.grant?.grantRef === att.consent.grantRef) return ctx.grant;
  if (ctx.grants) {
    // resolve the consent version that was active WHEN THE RECEIPT WAS ISSUED,
    // not the latest. A later re-grant must not retroactively change verification.
    return ctx.grants.getAt(att.consent.grantRef, att.time.issuedAt);
  }
  if (ctx.grant) return ctx.grant; // mismatch handled in check
  return null;
}

function finalize(checks: Check[]): Verdict {
  const failed = checks.filter((c) => c.severity === 'required' && !c.ok);
  const ok = failed.length === 0;
  const reasons = checks.filter((c) => !c.ok && c.reason).map((c) => `${c.name}: ${c.reason}`);
  return { ok, decision: ok ? 'permit' : 'deny', checks, reasons };
}
