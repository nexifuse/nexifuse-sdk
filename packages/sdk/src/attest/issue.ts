import {
  type Attestation,
  type AttestationType,
  type Actor,
  type ResourceRef,
  type ActionVerb,
  type PurposeOfUse,
  type ConsentRef,
  type Scope,
  type PolicyRef,
  type Binding,
  type ApprovalRef,
  type TimeWindow,
  SCHEMA_ID,
  validateShape,
} from '../schema/attestation.js';
import { hashRefOf } from '../crypto/hash.js';
import { canonicalBytes } from '../crypto/canonical.js';
import { attId, type Rng } from '../crypto/ulid.js';
import type { Signer } from '../crypto/signer.js';
import type { LogStore } from '../log/store.js';
import { GENESIS_PREV } from '../log/hashchain.js';
import { ShapeError } from '../errors.js';

/**
 * Input to `issue()`: the receipt fields to sign, the `signer`, and the `log` to append to. Unset
 * times default to `issuedAt` = now (from `clock`), `notBefore` = `issuedAt`, and `expiresAt` =
 * `issuedAt` + `ttlSeconds` (3600).
 */
export interface IssueParams {
  type: AttestationType;
  actor: Actor;
  subject: string;
  resource: ResourceRef;
  action: ActionVerb;
  purpose: PurposeOfUse;
  consent: ConsentRef;
  scope: Scope;
  policy: PolicyRef;
  binding?: Binding;
  /** reviewer-signed approvals bound into the signed core. */
  approvals?: ApprovalRef[];
  /** explicit window, or a ttl to derive expiresAt from issuedAt. */
  time?: Partial<TimeWindow> & { ttlSeconds?: number | undefined };
  signer: Signer;
  log: LogStore;
  /** injectable clock for deterministic vectors; defaults to wall clock. */
  clock?: (() => Date) | undefined;
  ulidOpts?: { time?: number; rng?: Rng };
}

const DEFAULT_TTL_SECONDS = 3600;

/** Stand-in proof so the core can be shape-checked before anything is signed or logged. */
const UNSIGNED_PROOF = {
  actorSig: 'unsigned',
  log: { logId: 'unlogged', seq: 0, prevHash: GENESIS_PREV, entryHash: GENESIS_PREV },
} as const;

function buildTime(p: IssueParams): TimeWindow {
  const now = (p.clock ?? (() => new Date()))();
  const issuedAt = p.time?.issuedAt ?? now.toISOString();
  const notBefore = p.time?.notBefore ?? issuedAt;
  const ttl = p.time?.ttlSeconds ?? DEFAULT_TTL_SECONDS;
  const expiresAt = p.time?.expiresAt ?? new Date(Date.parse(issuedAt) + ttl * 1000).toISOString();
  return { issuedAt, notBefore, expiresAt };
}

/**
 * Mint an Attestation: assemble the core, have the actor sign the canonical core
 * (delegated to a Signer - no key touches the framework), and append a tamper-
 * evident entry to the local hash-chained log. No chain write, no network.
 *
 * issue() is intentionally mechanical: the caller (NexiFuse client) is responsible
 * for having actually mediated consent + policy and for passing a truthful
 * `policy.decision`. The PHI invariant is enforced structurally - there is no
 * field here that can carry record contents.
 */
export async function issue(params: IssueParams): Promise<Attestation> {
  const time = buildTime(params);

  const core = {
    schema: SCHEMA_ID,
    id: attId(params.ulidOpts),
    type: params.type,
    actor: params.actor,
    subject: params.subject,
    resource: params.resource,
    action: params.action,
    purpose: params.purpose,
    consent: params.consent,
    scope: params.scope,
    policy: params.policy,
    ...(params.binding ? { binding: params.binding } : {}),
    ...(params.approvals && params.approvals.length > 0 ? { approvals: params.approvals } : {}),
    time,
  } as const;

  // Validate BEFORE signing or logging: a malformed receipt must not leave a signed entry
  // in the append-only log for an attestation that is never returned.
  const coreIssues = validateShape({ ...core, proof: UNSIGNED_PROOF });
  if (coreIssues.length > 0) {
    throw new ShapeError('attestation failed validation before issuance', coreIssues);
  }

  const coreHash = hashRefOf(core);
  const actorSig = await params.signer.signPayload(canonicalBytes(core));
  const entry = await params.log.append({ attId: core.id, coreHash, actorSig });

  const attestation: Attestation = {
    ...core,
    proof: {
      actorSig,
      log: {
        logId: entry.logId,
        seq: entry.seq,
        prevHash: entry.prevHash,
        entryHash: entry.entryHash,
      },
    },
  };

  const issues = validateShape(attestation);
  if (issues.length > 0) {
    throw new ShapeError('issued attestation failed self-validation', issues);
  }
  return attestation;
}
