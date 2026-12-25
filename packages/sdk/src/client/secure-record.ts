import {
  type Attestation,
  type Actor,
  type PurposeOfUse,
} from '../schema/attestation.js';
import { issue } from '../attest/issue.js';
import { verify, type Verdict } from '../attest/verify.js';
import type { Signer } from '../crypto/signer.js';
import type { LogStore } from '../log/store.js';
import {
  type GrantStore,
  type Grant,
  grantRefFor,
  grantValidAt,
  signGrant,
} from '../consent/grant.js';
import {
  resolveDischargedObligations,
  consumeApprovals,
  InMemoryApprovalNonceStore,
  type ApprovalNonceStore,
  type ReviewerAuthority,
  type SignedApproval,
} from '../consent/approval.js';
import { evaluatePolicy, DEFAULT_POLICY, type Policy, type PolicyRegistry, InMemoryPolicyRegistry } from '../policy/policy.js';
import type { DidResolver } from '../identity/did.js';
import {
  seal,
  openWithCommitment,
  addRecipient,
  removeRecipient,
  isRecipient,
  type SealedRecord,
  type SealedRecordV2,
  type Decryptor,
  type EncryptionKeyResolver,
} from '../crypto/envelope.js';

/**
 * The context a record's ciphertext is bound to: which draw, whose data. A sealed record
 * then decrypts only when presented for that same draw and subject, so swapping stored
 * records between draws or patients fails closed instead of showing the wrong chart.
 * Pass it as `{ context }` to open() a service-sealed record outside the service.
 */
export function recordContext(drawId: number, subject: string): string {
  return `draw:${drawId}#${subject}`;
}
import { ConsentError, PolicyError, NexiFuseError } from '../errors.js';

/**
 * SecureRecordService - NexiFuse as ENCRYPTION MIDDLEWARE.
 *
 * It ties two things into one call: (1) DID envelope encryption of the sensitive
 * data (encrypt once, wrap the content key to each recipient DID's public key),
 * and (2) a tamper-evident Attestation receipt. The plaintext is encrypted to
 * DIDs; the receipt carries only refs/hashes. Grant = add a DID envelope; revoke
 * = drop it. Every operation is gated and recorded, fail-closed.
 *
 * This is the piece a hospital Core route or a clinician/agent tool calls instead
 * of a "general encryption module": encryption is keyed by DID public/private keys
 * and produces a provable, PHI-blind receipt.
 */
export interface SecureRecordDeps {
  /** did -> encryption public key (RSA/X25519), backed by the host's key records. */
  encKeys: EncryptionKeyResolver;
  grants: GrantStore;
  log: LogStore;
  resolver: DidResolver;
  policies?: PolicyRegistry;
  policyDoc?: Policy;
  /** per-actor signing (Vault-backed in production); mints the attestation. */
  signerFor: (did: string) => Signer | Promise<Signer>;
  ttlSeconds?: number | undefined;
  clock?: () => Date;
  /**
   * Standing break-glass identity. When set, EVERY sealed record also gets an envelope
   * for this DID, so emergency access is cryptographically possible when the patient
   * cannot grant consent (unconscious, etc).
   *
   * This is a deliberate trade-off: one key can open any record, so it must be held
   * under strict custody (HSM / split control) and monitored. The control is that every
   * use is gated by policy, requires a RECORDED human approval, and leaves a permanent
   * break-glass attestation that only verifies once that review is discharged.
   */
  breakGlassDid?: string;
  /**
   * The reviewers whose signed approvals discharge human-review obligations (break-glass,
   * and grant/revoke/write by someone other than the patient): a set of DIDs, or a lookup
   * function. Without it, every signed approval is refused.
   */
  authorizedReviewers?: ReviewerAuthority;
  /**
   * Remembers used approvals so each is accepted once. Defaults to an in-memory store, which
   * is enough for one process that does not restart. Several instances need a shared,
   * durable store.
   */
  approvalNonces?: ApprovalNonceStore;
  /** Longest validity window (expiresAt - approvedAt) accepted for an approval. Default 3600. */
  approvalMaxLifetimeSeconds?: number;
  /**
   * Fired on every break-glass (emergency) access, before the plaintext is returned.
   * The review trail is the control for a standing emergency key, so surface this to
   * your SIEM / on-call immediately rather than waiting for a periodic audit. Never
   * receives PHI. Failures here are swallowed: alerting must not block emergency care.
   */
  onBreakGlass?: (event: {
    actorDid: string;
    subject: string;
    drawId: number;
    purpose: PurposeOfUse;
    at: string;
    /** obligation ids discharged by reviewer-signed evidence. */
    approvals: string[];
  }) => void | Promise<void>;
}

/** Returned by `SecureRecordService.seal`: the record to persist and the write attestation. */
export interface SealResult {
  /** always the current format (sealed/v2). */
  sealed: SealedRecordV2;
  attestation: Attestation;
}
/**
 * Returned by `SecureRecordService.grant`: the record with the grantee's envelope added
 * (persist it), the consent `grant` now in the grant store, and the grant attestation.
 */
export interface GrantResult<T extends SealedRecord = SealedRecord> {
  /** same format as the record passed in. */
  sealed: T;
  grant: Grant;
  attestation: Attestation;
}
/**
 * Returned by `SecureRecordService.read`: the decrypted record and the read attestation,
 * which binds to the record's keyed content commitment rather than to the plaintext.
 */
export interface ReadResult {
  plaintext: Buffer;
  attestation: Attestation;
}
/**
 * Returned by `SecureRecordService.revoke`: the record without the grantee's envelope
 * (persist it) and the revoke attestation.
 */
export interface RevokeResult<T extends SealedRecord = SealedRecord> {
  /** same format as the record passed in. */
  sealed: T;
  attestation: Attestation;
}

/**
 * Seals records to recipient DIDs (plus `breakGlassDid`, when configured) and returns a signed
 * attestation from each of `seal`, `grant`, `read`, and `revoke`. `read` decrypts only once
 * the consent grant (not needed for the subject's own or a break-glass read), the actor's
 * envelope, and policy all pass, and throws otherwise. Unwrapping uses the caller's `Decryptor`.
 */
export class SecureRecordService {
  readonly #d: SecureRecordDeps;
  readonly #policyDoc: Policy;
  readonly #policies: PolicyRegistry;
  readonly #nonces: ApprovalNonceStore;

  constructor(deps: SecureRecordDeps) {
    this.#d = deps;
    this.#policyDoc = deps.policyDoc ?? DEFAULT_POLICY;
    this.#policies = deps.policies ?? new InMemoryPolicyRegistry([this.#policyDoc]);
    this.#nonces = deps.approvalNonces ?? new InMemoryApprovalNonceStore(() => this.#now());
  }

  #now(): Date {
    return (this.#d.clock ?? (() => new Date()))();
  }

  async #encKey(did: string) {
    const k = await this.#d.encKeys.encKeyFor(did);
    if (!k) throw new NexiFuseError('no_enc_key', `no encryption key registered for ${did}`);
    return k;
  }

  /**
   * Resolve discharged obligations from reviewer-signed evidence only.
   * Self-mutations (actor === subject) may discharge obl.human-approval internally.
   */
  async #resolveApprovals(opts: {
    actorDid: string;
    subject: string;
    action: 'read' | 'write' | 'grant' | 'revoke' | 'derive';
    drawId: number;
    signedApprovals?: SignedApproval[] | undefined;
    selfAction?: boolean;
  }): Promise<{ obligationIds: string[]; approvals: SignedApproval[] }> {
    try {
      return await resolveDischargedObligations(opts.signedApprovals, this.#d.resolver, {
        subject: opts.subject,
        actorDid: opts.actorDid,
        action: opts.action,
        drawId: opts.drawId,
        at: this.#now(),
        authorizedReviewers: this.#d.authorizedReviewers,
        maxLifetimeSeconds: this.#d.approvalMaxLifetimeSeconds ?? 3600,
        selfAction: opts.selfAction === true,
      });
    } catch (e) {
      throw new PolicyError((e as Error).message);
    }
  }

  /** Mark approvals used once the action is permitted, before it takes effect. */
  async #consume(approvals: SignedApproval[]): Promise<void> {
    try {
      await consumeApprovals(approvals, this.#nonces);
    } catch (e) {
      throw new PolicyError((e as Error).message);
    }
  }

  /**
   * Policy gate: permit + every human-approval obligation discharged, or throw.
   *
   * Call this BEFORE decrypting. Decryption must never happen for an access the policy
   * would refuse, even though the plaintext would not be returned - a refused emergency
   * read should not touch the record at all.
   */
  #gatePolicy(opts: {
    role: Actor['role'];
    action: 'read' | 'write' | 'grant' | 'revoke' | 'derive';
    purpose: PurposeOfUse;
    method: Grant['method'];
    /** obligation ids discharged by verified signed evidence (or self-action). */
    obligationIds?: string[];
  }) {
    const evalRes = evaluatePolicy(this.#policyDoc, {
      role: opts.role,
      action: opts.action,
      purpose: opts.purpose,
      method: opts.method,
      ...(opts.obligationIds ? { approvals: opts.obligationIds } : {}),
    });
    if (evalRes.decision !== 'permit') throw new PolicyError(`policy denied: ${evalRes.reasons.join('; ')}`);
    const blocking = evalRes.obligations.filter((o) => !o.fulfilled);
    if (blocking.length > 0) {
      throw new PolicyError(
        `human-in-the-loop required: unfulfilled obligations ${blocking.map((o) => o.id).join(', ')}. ` +
          `Pass reviewer-signed approvals (signedApprovals) to proceed.`,
      );
    }
    return evalRes;
  }

  async #mint(opts: {
    actor: Actor;
    subject: string;
    drawId: number;
    action: 'read' | 'write' | 'grant' | 'revoke' | 'derive';
    purpose: PurposeOfUse;
    scope: string[];
    method: Grant['method'];
    grantRef: string;
    /** obligation ids from verified signed evidence / self-action. */
    obligationIds?: string[];
    signedApprovals?: SignedApproval[] | undefined;
    inputsHash?: string | undefined;
    recordType?: string | undefined;
  }): Promise<Attestation> {
    const evalRes = evaluatePolicy(this.#policyDoc, {
      role: opts.actor.role,
      action: opts.action,
      purpose: opts.purpose,
      method: opts.method,
      ...(opts.obligationIds ? { approvals: opts.obligationIds } : {}),
    });
    if (evalRes.decision !== 'permit') throw new PolicyError(`policy denied: ${evalRes.reasons.join('; ')}`);
    const blocking = evalRes.obligations.filter((o) => !o.fulfilled);
    if (blocking.length > 0) {
      throw new PolicyError(
        `human-in-the-loop required: ${blocking.map((o) => o.id).join(', ')}. ` +
          `Pass reviewer-signed approvals (signedApprovals) to proceed.`,
      );
    }

    const signer = await this.#d.signerFor(opts.actor.did);
    const now = this.#now();
    return issue({
      type: opts.action === 'read' || opts.action === 'write' ? 'access' : 'action',
      actor: opts.actor,
      subject: opts.subject,
      resource: { drawId: opts.drawId, ...(opts.recordType ? { recordType: opts.recordType } : {}), fhir: opts.scope },
      action: opts.action,
      purpose: opts.purpose,
      consent: { grantRef: opts.grantRef, method: opts.method, verifiedAt: now.toISOString() },
      scope: { fhir: opts.scope, minimumNecessary: true },
      policy: { id: this.#policyDoc.id, version: this.#policyDoc.version, decision: 'permit', obligations: evalRes.obligations },
      ...(opts.inputsHash ? { binding: { inputsHash: opts.inputsHash } } : {}),
      ...(opts.signedApprovals && opts.signedApprovals.length > 0 ? { approvals: opts.signedApprovals } : {}),
      time: { ttlSeconds: this.#d.ttlSeconds },
      signer,
      log: this.#d.log,
      clock: this.#d.clock,
    });
  }

  /**
   * SEAL: encrypt data to the owner (and optional initial recipients), then attest
   * the write. Returns the sealed record to persist + the attestation.
   */
  async seal(input: {
    data: Buffer | string;
    owner: Actor; // the data owner acting (usually the patient)
    subject?: string; // whose data (defaults to owner.did)
    drawId: number;
    recordType?: string | undefined;
    purpose?: PurposeOfUse;
    scope: string[];
    /** additional recipient DIDs to seal to at creation. */
    alsoTo?: string[];
  }): Promise<SealResult> {
    const subject = input.subject ?? input.owner.did;
    const recipients = [await this.#encKey(input.owner.did)];
    for (const did of input.alsoTo ?? []) recipients.push(await this.#encKey(did));
    // Standing emergency envelope, so break-glass is possible when the patient cannot consent.
    const bg = this.#d.breakGlassDid;
    if (bg && bg !== input.owner.did && !(input.alsoTo ?? []).includes(bg)) {
      recipients.push(await this.#encKey(bg));
    }
    const sealed = seal(input.data, recipients, { context: recordContext(input.drawId, subject) });
    // Owner sealing their own record: service-controlled self-action discharge of
    // obl.human-approval (not a caller-supplied obligation id string).
    const { obligationIds } = await this.#resolveApprovals({
      actorDid: input.owner.did,
      subject,
      action: 'write',
      drawId: input.drawId,
      selfAction: true,
    });
    const attestation = await this.#mint({
      actor: input.owner,
      subject,
      drawId: input.drawId,
      action: 'write',
      purpose: input.purpose ?? 'treatment',
      scope: input.scope,
      method: 'patient-key',
      grantRef: grantRefFor(input.drawId, input.owner.did),
      // Keyed content commitment: binds the receipt to this record without a guessable hash.
      inputsHash: sealed.contentCommit,
      ...(input.recordType ? { recordType: input.recordType } : {}),
      obligationIds,
    });
    return { sealed, attestation };
  }

  /**
   * GRANT: add a recipient's DID envelope (cryptographic share) + record an explicit,
   * patient-signed consent grant + attest. The grantor must be able to open the
   * record (they hold a DID envelope).
   */
  async grant<T extends SealedRecord>(input: {
    sealed: T;
    drawId: number;
    subject: string; // patient DID (owner)
    subjectSigner?: Signer; // to patient-sign the grant (recommended)
    grantorDecryptor: Decryptor; // an existing recipient (usually the owner)
    grantee: string; // DID to grant
    granteeRole?: Actor['role'];
    scope: string[];
    purpose: PurposeOfUse;
    method?: Grant['method'];
    /** who performs the grant action in the attestation (defaults to the subject). */
    actor?: Actor;
    /** reviewer-signed approval evidence for high-risk grant (required when actor ≠ subject). */
    signedApprovals?: SignedApproval[] | undefined;
    issuedAt?: string;
    expiresAt?: string;
  }): Promise<GrantResult<T>> {
    // 0. policy first: a grant the policy refuses must not decrypt the content key or
    //    reach the grant store, where it would stand as consent with no receipt for it.
    const actor: Actor = input.actor ?? { did: input.subject, kind: 'human', role: 'PATIENT' };
    const method = input.method ?? 'patient-key';
    const { obligationIds, approvals } = await this.#resolveApprovals({
      actorDid: actor.did,
      subject: input.subject,
      action: 'grant',
      drawId: input.drawId,
      signedApprovals: input.signedApprovals,
      selfAction: actor.did === input.subject && actor.role === 'PATIENT' && actor.kind === 'human',
    });
    this.#gatePolicy({ role: actor.role, action: 'grant', purpose: input.purpose, method, obligationIds });
    await this.#consume(approvals);

    // 1. cryptographic share: re-wrap the content key to the grantee's public key.
    const granteeKey = await this.#encKey(input.grantee);
    const sealed = await addRecipient(input.sealed, input.grantorDecryptor, granteeKey);

    // 2. explicit, patient-signed consent grant (scope/expiry/history).
    const base: Grant = {
      grantRef: grantRefFor(input.drawId, input.grantee),
      subject: input.subject,
      grantee: input.grantee,
      resource: { drawId: input.drawId },
      scope: { fhir: input.scope },
      purpose: [input.purpose],
      method,
      issuedAt: input.issuedAt ?? this.#now().toISOString(),
      ...(input.expiresAt ? { expiresAt: input.expiresAt } : {}),
    };
    const grant = input.subjectSigner ? await signGrant(base, input.subjectSigner) : base;
    await this.#d.grants.grant(grant);

    // 3. attest the grant action.
    const attestation = await this.#mint({
      actor,
      subject: input.subject,
      drawId: input.drawId,
      action: 'grant',
      purpose: input.purpose,
      scope: input.scope,
      method: grant.method,
      grantRef: grant.grantRef,
      obligationIds,
      ...(approvals.length > 0 ? { signedApprovals: approvals } : {}),
    });
    return { sealed, grant, attestation };
  }

  /**
   * READ: gate consent + policy, decrypt for the requesting DID, attest the access.
   * Two independent gates - the consent grant AND the cryptographic envelope - both
   * must hold, or it fails closed.
   */
  async read(input: {
    sealed: SealedRecord;
    drawId: number;
    subject: string;
    actor: Actor;
    actorDecryptor: Decryptor;
    purpose: PurposeOfUse;
    scope: string[];
    recordType?: string | undefined;
    /** reviewer-signed approval evidence (required for break-glass / human-review obligations). */
    signedApprovals?: SignedApproval[] | undefined;
    /**
     * EMERGENCY read. Only valid for the configured break-glass identity, and only when
     * the patient could not grant consent. There is no patient grant to check, so the
     * controls are: policy must permit break-glass for this role, a human approval must
     * be recorded (obl.breakglass-review via signedApprovals), the actor must still hold
     * an envelope, and the resulting attestation is permanently marked break-glass for
     * post-hoc review.
     */
    breakGlass?: boolean;
  }): Promise<ReadResult> {
    const grantRef = grantRefFor(input.drawId, input.actor.did);
    const now = this.#now().toISOString();
    const emergency = input.breakGlass === true;

    if (emergency) {
      if (!this.#d.breakGlassDid) throw new ConsentError('break-glass requested but no break-glass identity is configured');
      if (input.actor.did !== this.#d.breakGlassDid) {
        throw new ConsentError(`break-glass is restricted to ${this.#d.breakGlassDid}, not ${input.actor.did}`);
      }
    }

    // The data subject reading their own record. There is no third party to consent to,
    // so requiring the patient to issue themselves a grant is a contradiction: the
    // verifier already accepts this (verify.ts treats a patient actor whose DID equals
    // the subject as satisfied consent) and DEFAULT_POLICY already carries
    // r.patient-access for it, so without this branch the engine refuses to mint
    // receipts its own verifier would accept. Gate 2 below still applies: they must
    // hold an envelope, which for their own record they always do.
    const selfAccess =
      !emergency &&
      input.actor.did === input.subject &&
      input.actor.role === 'PATIENT' &&
      input.actor.kind === 'human';

    let consentMethod: Grant['method'] = 'break-glass';
    if (selfAccess) {
      consentMethod = 'patient-key';
    } else if (!emergency) {
      // gate 1: authorization (consent grant version valid NOW - not a future re-grant)
      const grant = await this.#d.grants.getAt(grantRef, now);
      if (!grant) throw new ConsentError(`no consent grant for ${input.actor.did} on draw:${input.drawId}`);
      const valid = grantValidAt(grant, now);
      if (!valid.ok) throw new ConsentError(`consent not valid: ${valid.reason}`);
      if (!grant.purpose.includes(input.purpose)) throw new ConsentError(`purpose ${input.purpose} not authorized`);
      if (!input.scope.every((s) => grant.scope.fhir.includes(s))) {
        throw new ConsentError(`scope [${input.scope.join(", ")}] exceeds grant [${grant.scope.fhir.join(", ")}]`);
      }
      consentMethod = grant.method;
    }

    // gate 2: cryptographic (must hold a DID envelope) - applies to emergency reads too
    if (!isRecipient(input.sealed, input.actor.did)) {
      throw new ConsentError(`${input.actor.did} holds no envelope for this record (access was revoked or never granted)`);
    }

    const { obligationIds, approvals } = await this.#resolveApprovals({
      actorDid: input.actor.did,
      subject: input.subject,
      action: 'read',
      drawId: input.drawId,
      signedApprovals: input.signedApprovals,
    });

    // Gate on policy BEFORE decrypting: a refused access must never touch the record.
    this.#gatePolicy({
      role: input.actor.role,
      action: 'read',
      purpose: input.purpose,
      method: consentMethod,
      obligationIds,
    });
    await this.#consume(approvals);

    // Also yields the content commitment - computed for v1 records, so read receipts never
    // carry a legacy record's plaintext sha256.
    const { plaintext, contentCommit } = await openWithCommitment(input.sealed, input.actorDecryptor, {
      context: recordContext(input.drawId, input.subject),
    });

    // A standing emergency key can open any record, so make every use loud immediately.
    if (emergency && this.#d.onBreakGlass) {
      try {
        await this.#d.onBreakGlass({
          actorDid: input.actor.did,
          subject: input.subject,
          drawId: input.drawId,
          purpose: input.purpose,
          at: now,
          approvals: obligationIds,
        });
      } catch {
        // alerting must never block emergency care; the attestation is still the record of truth
      }
    }

    const attestation = await this.#mint({
      actor: input.actor,
      subject: input.subject,
      drawId: input.drawId,
      action: 'read',
      purpose: input.purpose,
      scope: input.scope,
      method: consentMethod,
      grantRef,
      inputsHash: contentCommit,
      ...(input.recordType ? { recordType: input.recordType } : {}),
      obligationIds,
      ...(approvals.length > 0 ? { signedApprovals: approvals } : {}),
    });
    return { plaintext, attestation };
  }

  /**
   * REVOKE: drop the grantee's DID envelope (they can no longer decrypt) + revoke the
   * consent grant (future access refused; past attestations remain valid facts) +
   * attest. Persist the returned sealed record.
   */
  async revoke<T extends SealedRecord>(input: {
    sealed: T;
    drawId: number;
    subject: string;
    grantee: string;
    actor?: Actor;
    purpose?: PurposeOfUse;
    scope?: string[];
    /** reviewer-signed approval evidence (required when actor ≠ subject). */
    signedApprovals?: SignedApproval[] | undefined;
  }): Promise<RevokeResult<T>> {
    const grantRef = grantRefFor(input.drawId, input.grantee);
    const actor: Actor = input.actor ?? { did: input.subject, kind: 'human', role: 'PATIENT' };
    const purpose = input.purpose ?? 'treatment';
    // Policy first: a revocation the policy refuses must not reach the grant store.
    const { obligationIds, approvals } = await this.#resolveApprovals({
      actorDid: actor.did,
      subject: input.subject,
      action: 'revoke',
      drawId: input.drawId,
      signedApprovals: input.signedApprovals,
      selfAction: actor.did === input.subject && actor.role === 'PATIENT' && actor.kind === 'human',
    });
    this.#gatePolicy({ role: actor.role, action: 'revoke', purpose, method: 'patient-key', obligationIds });
    await this.#consume(approvals);
    const sealed = removeRecipient(input.sealed, input.grantee);
    await this.#d.grants.revoke(grantRef, this.#now().toISOString());
    const attestation = await this.#mint({
      actor,
      subject: input.subject,
      drawId: input.drawId,
      action: 'revoke',
      purpose,
      scope: input.scope ?? ['*'],
      method: 'patient-key',
      grantRef,
      obligationIds,
      ...(approvals.length > 0 ? { signedApprovals: approvals } : {}),
    });
    return { sealed, attestation };
  }

  /** Verify any attestation this service produced (SDK verifier, unchanged). */
  async verify(att: Attestation): Promise<Verdict> {
    return verify(att, {
      didResolver: this.#d.resolver,
      grants: this.#d.grants,
      policies: this.#policies,
      logSegment: await this.#d.log.all(),
      authorizedReviewers: this.#d.authorizedReviewers,
      now: this.#now(),
    });
  }
}
