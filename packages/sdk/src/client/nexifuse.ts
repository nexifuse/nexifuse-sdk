import {
  type Attestation,
  type Actor,
  type ResourceRef,
  type PurposeOfUse,
  type ActionVerb,
  type ConsentRef,
  type PolicyRef,
} from '../schema/attestation.js';
import { issue, type IssueParams } from '../attest/issue.js';
import { verify, type Verdict, type VerificationContext } from '../attest/verify.js';
import type { Signer } from '../crypto/signer.js';
import type { LogStore } from '../log/store.js';
import { type GrantStore, grantValidAt } from '../consent/grant.js';
import {
  resolveDischargedObligations,
  consumeApprovals,
  InMemoryApprovalNonceStore,
  type ApprovalNonceStore,
  type ReviewerAuthority,
  type SignedApproval,
} from '../consent/approval.js';
import {
  type PolicyRegistry,
  type Policy,
  evaluatePolicy,
  DEFAULT_POLICY,
} from '../policy/policy.js';
import type { DidResolver } from '../identity/did.js';
import { type RecordSource, type RecordHandle, TransportRecorder } from './adapters.js';
import { ConsentError, PolicyError, ScopeError, NexiFuseError } from '../errors.js';
import crypto from 'node:crypto';
import { canonicalBytes } from '../crypto/canonical.js';
import { hashRefOf, isBindingRef } from '../crypto/hash.js';
import type { Rng } from '../crypto/ulid.js';

/**
 * Settings for a `NexiFuse` client: who acts (`actor`, signing with `signer`), the consent
 * `grants` and DID `resolver` it checks against, the `log` receipts are appended to, and the
 * `recordSource` it fetches from. `policyDoc` defaults to `DEFAULT_POLICY`.
 */
export interface NexiFuseConfig {
  /** on-prem Hub URL - records stay here; never a NexiFuse cloud. */
  hub: string;
  /** signer reference for display/telemetry (e.g. "vault:agent-123"). */
  identity?: string;
  signer: Signer;
  actor: Actor;
  log: LogStore;
  grants: GrantStore;
  resolver: DidResolver;
  recordSource: RecordSource;
  policies?: PolicyRegistry;
  policy?: { id: string; version: string };
  /** the policy object used for local evaluation (defaults to DEFAULT_POLICY). */
  policyDoc?: Policy;
  clock?: () => Date;
  transport?: TransportRecorder;
  defaultTtlSeconds?: number;
  ulidRng?: Rng;
  /**
   * The reviewers whose signed approvals discharge human-review obligations: a set of DIDs,
   * or a lookup function. Without it, every signed approval is refused.
   */
  authorizedReviewers?: ReviewerAuthority;
  /**
   * Remembers used approvals so each is accepted once. Defaults to an in-memory store for
   * this client; share one durable store across clients, processes and restarts.
   */
  approvalNonces?: ApprovalNonceStore;
  /** Longest validity window (expiresAt - approvedAt) accepted for an approval. Default 3600. */
  approvalMaxLifetimeSeconds?: number;
}

/**
 * Input to `NexiFuse.access`. `scope.fhir` must name at least one entry: there is no default
 * scope, and an empty one throws `ScopeError`.
 */
export interface AccessParams {
  subject: string;
  resource: ResourceRef;
  purpose: PurposeOfUse;
  scope: { fhir: string[]; minimumNecessary?: boolean };
  /** reviewer-signed approval evidence (required for break-glass / human-review). */
  signedApprovals?: SignedApproval[] | undefined;
}

/**
 * Input to `NexiFuse.attest`. `inputsHash` must be `kc:<64 hex>` (from `inputsCommitmentOf`)
 * or `sha256:<64 hex>`, or `attest` throws. The actor's consent grant is checked as for
 * `access`, so `subject` (the patient DID) is needed too: without it `attest` throws
 * `ConsentError`. `scope.fhir` must name at least one entry: there is no default scope,
 * and an empty one throws `ScopeError`.
 */
export interface AttestParams {
  action: ActionVerb;
  resource: ResourceRef;
  purpose: PurposeOfUse;
  /** the patient DID. Required at runtime; optional in the type only to keep the 1.x API. */
  subject?: string;
  /** binds the claim to the exact inputs used - NO PHI, just a hash. */
  inputsHash: string;
  /** required at runtime; optional in the type only to keep the 1.x API. */
  scope?: { fhir: string[]; minimumNecessary?: boolean };
  /** reviewer-signed approval evidence for high-risk actions. */
  signedApprovals?: SignedApproval[] | undefined;
}

/**
 * Result of `NexiFuse.checkConsent`: `allowed` is true only when `reasons` is empty, and
 * `grantRef` names the matching grant when one was found.
 */
export interface ConsentCheck {
  allowed: boolean;
  reasons: string[];
  grantRef?: string;
}

/**
 * NexiFuse - the developer-facing client. Thin orchestration over the engine:
 * mediate consent + policy, fetch from the Hub, mint an attestation. "Three lines
 * to a verified attestation" (§3). Safe by default, fail-closed.
 */
export class NexiFuse {
  readonly #cfg: NexiFuseConfig;
  readonly #policyDoc: Policy;
  readonly #nonces: ApprovalNonceStore;

  constructor(cfg: NexiFuseConfig) {
    this.#cfg = cfg;
    this.#policyDoc = cfg.policyDoc ?? DEFAULT_POLICY;
    this.#nonces = cfg.approvalNonces ?? new InMemoryApprovalNonceStore(() => this.now());
  }

  get actor(): Actor {
    return this.#cfg.actor;
  }

  private now(): Date {
    return (this.#cfg.clock ?? (() => new Date()))();
  }

  private policyRef(): { id: string; version: string } {
    return this.#cfg.policy ?? { id: this.#policyDoc.id, version: this.#policyDoc.version };
  }

  /** Read-only consent check - never mints. Used by agents before reasoning. */
  async checkConsent(p: { subject: string; resource: ResourceRef; purpose: PurposeOfUse; scope?: string[] }): Promise<ConsentCheck> {
    const reasons: string[] = [];
    const grants = await this.#cfg.grants.snapshot();
    const grant = grants.find(
      (g) => g.resource.drawId === p.resource.drawId && g.grantee === this.#cfg.actor.did && g.subject === p.subject,
    );
    if (!grant) {
      return { allowed: false, reasons: [`no grant for ${this.#cfg.actor.did} on draw:${p.resource.drawId}`] };
    }
    const at = this.now().toISOString();
    const valid = grantValidAt(grant, at);
    if (!valid.ok) reasons.push(`grant invalid: ${valid.reason}`);
    if (!grant.purpose.includes(p.purpose)) reasons.push(`purpose ${p.purpose} not authorized`);
    if (p.scope && !p.scope.every((s) => grant.scope.fhir.includes(s))) {
      reasons.push(`scope [${p.scope.join(", ")}] exceeds grant [${grant.scope.fhir.join(", ")}]`);
    }
    const evalRes = evaluatePolicy(this.#policyDoc, {
      role: this.#cfg.actor.role,
      action: 'read',
      purpose: p.purpose,
      method: grant.method,
    });
    if (evalRes.decision !== 'permit') reasons.push(`policy: ${evalRes.reasons.join('; ')}`);
    return { allowed: reasons.length === 0, reasons, grantRef: grant.grantRef };
  }

  /** Gated access -> returns the (still-encrypted) record AND a compliance proof. */
  async access(p: AccessParams): Promise<{ record: RecordHandle; attestation: Attestation }> {
    if (!p.scope?.fhir || p.scope.fhir.length === 0) {
      throw new ScopeError('access requires an explicit scope (default is deny-all)');
    }
    // Consent is looked up by subject, and an empty one would skip it: the receipt would
    // record self-access while the record fetched is whoever's the draw is.
    if (typeof p.subject !== 'string' || p.subject.length === 0) {
      throw new ConsentError('access requires the data subject (the patient DID) to check consent against');
    }
    const att = await this.#mint('access', 'read', {
      subject: p.subject,
      resource: p.resource,
      purpose: p.purpose,
      scope: p.scope,
      signedApprovals: p.signedApprovals,
    });

    // Records stay on the Hub; PHI travels only on the Hub↔caller path.
    const record = await this.#cfg.recordSource.fetch(p.resource.drawId);
    this.#cfg.transport?.send({ host: this.#cfg.hub, kind: 'hub', payload: { fetch: p.resource.drawId } });
    if (!record) throw new NexiFuseError('record_not_found', `record draw:${p.resource.drawId} not found on Hub`);

    return { record, attestation: att };
  }

  /** Attest to a derived action (e.g. an agent summarized labs) without leaking inputs. */
  async attest(p: AttestParams): Promise<Attestation> {
    if (!isBindingRef(p.inputsHash)) {
      throw new NexiFuseError(
        'bad_binding',
        'attest() requires inputsHash = "kc:<64 hex>" (inputsCommitmentOf) or "sha256:<64 hex>" (binds the claim to real inputs)',
      );
    }
    // Without a subject there is no grant to check, and a receipt naming the actor as its own
    // subject would verify as self-access.
    if (typeof p.subject !== 'string' || p.subject.length === 0) {
      throw new ConsentError('attest requires the data subject (the patient DID) to check consent against');
    }
    if (!p.scope?.fhir || p.scope.fhir.length === 0) {
      throw new ScopeError('attest requires an explicit scope (default is deny-all)');
    }
    return this.#mint('action', p.action, {
      subject: p.subject,
      resource: p.resource,
      purpose: p.purpose,
      scope: p.scope,
      signedApprovals: p.signedApprovals,
      inputsHash: p.inputsHash,
    });
  }

  /** Verify using THIS deployment's resolver/grants/policies (convenience). */
  async selfVerify(att: Attestation, extra?: Partial<VerificationContext>): Promise<Verdict> {
    const ctx: VerificationContext = {
      didResolver: this.#cfg.resolver,
      grants: this.#cfg.grants,
      policies: this.#cfg.policies,
      logSegment: await this.#cfg.log.all(),
      authorizedReviewers: this.#cfg.authorizedReviewers,
      now: this.now(),
      ...extra,
    };
    return verify(att, ctx);
  }

  /** Stateless verification (the open, copyable part of the product). */
  static verify(att: Attestation, ctx: VerificationContext): Promise<Verdict> {
    return verify(att, ctx);
  }

  // ---- internals ----

  async #mint(
    type: 'access' | 'action',
    action: ActionVerb,
    p: {
      subject: string;
      resource: ResourceRef;
      purpose: PurposeOfUse;
      scope: { fhir: string[]; minimumNecessary?: boolean };
      signedApprovals?: SignedApproval[] | undefined;
      inputsHash?: string | undefined;
    },
  ): Promise<Attestation> {
    // 1. Consent - fail closed, for every receipt. There is no path without a grant.
    const grants = await this.#cfg.grants.snapshot();
    const grant = grants.find(
      (g) => g.resource.drawId === p.resource.drawId && g.grantee === this.#cfg.actor.did && g.subject === p.subject,
    );
    if (!grant) throw new ConsentError(`no consent grant for ${this.#cfg.actor.did} on draw:${p.resource.drawId}`);
    const at = this.now().toISOString();
    const valid = grantValidAt(grant, at);
    if (!valid.ok) throw new ConsentError(`consent not valid: ${valid.reason}`, { grantRef: grant.grantRef });
    if (!grant.purpose.includes(p.purpose)) throw new ConsentError(`purpose ${p.purpose} not authorized by grant`);
    if (!p.scope.fhir.every((s) => grant.scope.fhir.includes(s))) {
      throw new ScopeError(`requested scope [${p.scope.fhir.join(", ")}] exceeds grant [${grant.scope.fhir.join(", ")}]`);
    }

    // 2. Policy - evaluate, fail closed, enforce human-in-the-loop via SIGNED approvals only.
    const method = grant.method;
    let obligationIds: string[];
    let verifiedApprovals: SignedApproval[];
    try {
      const resolved = await resolveDischargedObligations(p.signedApprovals, this.#cfg.resolver, {
        subject: p.subject,
        actorDid: this.#cfg.actor.did,
        action,
        drawId: p.resource.drawId,
        at: this.now(),
        authorizedReviewers: this.#cfg.authorizedReviewers,
        maxLifetimeSeconds: this.#cfg.approvalMaxLifetimeSeconds ?? 3600,
      });
      obligationIds = resolved.obligationIds;
      verifiedApprovals = resolved.approvals;
    } catch (e) {
      throw new PolicyError((e as Error).message);
    }
    const evalRes = evaluatePolicy(this.#policyDoc, {
      role: this.#cfg.actor.role,
      action,
      purpose: p.purpose,
      method,
      approvals: obligationIds,
    });
    if (evalRes.decision !== 'permit') {
      throw new PolicyError(`policy denied: ${evalRes.reasons.join('; ')}`, evalRes);
    }
    const blocking = evalRes.obligations.filter((o) => !o.fulfilled);
    if (blocking.length > 0) {
      throw new PolicyError(
        `human-in-the-loop required: unfulfilled obligations ${blocking.map((o) => o.id).join(', ')}. ` +
          `Pass reviewer-signed approvals (signedApprovals) to proceed.`,
        { obligations: blocking },
      );
    }
    // Permitted: mark the approvals used before the receipt exists, so none is accepted twice.
    try {
      await consumeApprovals(verifiedApprovals, this.#nonces);
    } catch (e) {
      throw new PolicyError((e as Error).message);
    }

    const pr = this.policyRef();
    const policy: PolicyRef = {
      id: pr.id,
      version: pr.version,
      decision: 'permit',
      obligations: evalRes.obligations,
    };
    const consent: ConsentRef = {
      grantRef: grant.grantRef,
      method,
      verifiedAt: this.now().toISOString(),
    };

    const params: IssueParams = {
      type,
      actor: this.#cfg.actor,
      subject: p.subject,
      resource: p.resource,
      action,
      purpose: p.purpose,
      consent,
      scope: { fhir: p.scope.fhir, minimumNecessary: p.scope.minimumNecessary ?? true },
      policy,
      ...(p.inputsHash ? { binding: { inputsHash: p.inputsHash } } : {}),
      ...(verifiedApprovals.length > 0 ? { approvals: verifiedApprovals } : {}),
      time: { ttlSeconds: this.#cfg.defaultTtlSeconds },
      signer: this.#cfg.signer,
      log: this.#cfg.log,
      clock: this.#cfg.clock,
      // Bind ULID time to the injectable clock so evidence regenerations are byte-stable.
      ...((this.#cfg.ulidRng || this.#cfg.clock)
        ? {
            ulidOpts: {
              ...(this.#cfg.clock ? { time: this.#cfg.clock().getTime() } : {}),
              ...(this.#cfg.ulidRng ? { rng: this.#cfg.ulidRng } : {}),
            },
          }
        : {}),
    };
    return issue(params);
  }
}

/**
 * Plain sha256 of an action's inputs (NO PHI - caller passes a digestible repr).
 * Anyone holding the receipt can test guesses against it, so use it only for inputs
 * that cannot be guessed; otherwise use inputsCommitmentOf.
 */
export function inputsHashOf(value: unknown): string {
  return hashRefOf(value);
}

const MIN_COMMIT_KEY_BYTES = 32;

function commitKeyBytes(key: Buffer | string): Buffer {
  const k = typeof key === 'string' ? Buffer.from(key, 'utf8') : key;
  if (k.length < MIN_COMMIT_KEY_BYTES) {
    throw new NexiFuseError('bad_binding', `commitment key must be at least ${MIN_COMMIT_KEY_BYTES} bytes`);
  }
  return k;
}

/**
 * Keyed commitment to an action's inputs: "kc:<64 hex>" = HMAC-SHA256(key, inputs).
 * A receipt holder cannot confirm a guessed input without `key`, which the operator
 * keeps (e.g. in Vault) and shares only with auditors. Bytes are committed as-is; any
 * other value by its canonical JSON. Pass the result to attest({ inputsHash }).
 */
export function inputsCommitmentOf(value: unknown, key: Buffer | string): string {
  const isBytes = value instanceof Uint8Array;
  const body = isBytes ? Buffer.from(value) : canonicalBytes(value);
  const mac = crypto.createHmac('sha256', commitKeyBytes(key));
  mac.update(`nexifuse.inputs-commit/v1\x1f${isBytes ? 'bytes' : 'json'}\x1f`, 'utf8');
  return 'kc:' + mac.update(body).digest('hex');
}

/** Constant-time check that `commitment` came from inputsCommitmentOf(value, key). */
export function verifyInputsCommitment(commitment: string, value: unknown, key: Buffer | string): boolean {
  const a = Buffer.from(commitment, 'utf8');
  const b = Buffer.from(inputsCommitmentOf(value, key), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
