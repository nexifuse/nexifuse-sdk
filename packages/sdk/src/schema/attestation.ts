/**
 * NexiFuse Attestation - v1 schema (FROZEN in Phase 0).
 *
 * An Attestation is a small, signed, tamper-evident receipt that says
 *   "actor X did action Y on resource Z, under consent C and policy P, at time T."
 *
 * INVARIANT (P0): an Attestation never contains PHI. Resources are referenced by
 * `drawId`/type; inputs by hash. The verifier never needs the record. This module
 * intentionally has NO field that can carry record contents - keep it that way.
 *
 * Shape is W3C Verifiable-Credential-aligned (a lean VC *profile*, not the full
 * envelope) so we get interop without the bloat.
 */

export const SCHEMA_ID = 'nexifuse.attest/v1' as const;

/** The 9-tier role enum shared with the NexiFuse Hub. */
export type Role =
  | 'SUPER_ADMIN'
  | 'HUB_ADMIN'
  | 'DOCTOR'
  | 'NURSE'
  | 'LAB_TECHNICIAN'
  | 'PHARMACIST'
  | 'RECEPTIONIST'
  | 'STAFF'
  | 'PATIENT'
  | 'AGENT';

/** What kind of party an `Actor` is. */
export type ActorKind = 'human' | 'service' | 'agent';

/** access = a gated read/write; action = a thing an actor did (e.g. a derivation). */
export type AttestationType = 'access' | 'action';

/** What the actor did to the resource. A `derive` receipt must carry a `binding` of its inputs. */
export type ActionVerb = 'read' | 'write' | 'grant' | 'revoke' | 'derive';

/** HL7 PurposeOfUse codes we accept. */
export type PurposeOfUse =
  | 'treatment'
  | 'payment'
  | 'operations'
  | 'patient-access'
  | 'research';

/**
 * How consent for the access was established; policy rules can match on it. For `break-glass`,
 * `verify()` checks no grant and passes consent only when a reviewer-signed approval discharges
 * the break-glass review obligation the policy attached.
 */
export type ConsentMethod = 'patient-key' | 'delegated' | 'break-glass';

/** The decision the issuer recorded for the request; `verify()` accepts only `permit`. */
export type PolicyDecision = 'permit' | 'deny';

/**
 * The party that performed the action. `proof.actorSig` must be made with a key whose `kid`
 * belongs to `did`.
 */
export interface Actor {
  /** did:nxid:… */
  did: string;
  kind: ActorKind;
  role: Role;
  /** optional delegation chain: did:nxid:… */
  onBehalfOf?: string;
}

/** The record acted on, referenced by Midnight draw id and type only, never by content. */
export interface ResourceRef {
  /** existing immutable Midnight reference (Metadata.draw_id). */
  drawId: number;
  /** existing plaintext type, NOT content (Metadata.record_type). */
  recordType?: string | undefined;
  /** FHIR resource types in scope. */
  fhir?: string[];
}

/**
 * The consent the access relied on. `verify()` checks that the grant named by `grantRef` was
 * valid at `time.issuedAt`, except for self-access (the patient acting as the subject) and break-glass.
 */
export interface ConsentRef {
  /** points at an explicit grant: "draw:1423#did:…". */
  grantRef: string;
  method: ConsentMethod;
  /** RFC3339 timestamp at which consent was confirmed valid. */
  verifiedAt: string;
}

/** What the access was limited to. `verify()` requires `minimumNecessary` to be `true`. */
export interface Scope {
  /**
   * FHIR resource types covered; must be non-empty. `verify()` requires it to include every
   * type in `resource.fhir` and, when a grant is checked, to stay within the grant's scope.
   */
  fhir: string[];
  /** HIPAA minimum-necessary assertion. */
  minimumNecessary: boolean;
}

/**
 * The policy the issuer evaluated and what it recorded. `verify()` treats these as claims:
 * given `VerificationContext.policies`, it reloads the policy by `id` and `version` and
 * re-evaluates it.
 */
export interface PolicyRef {
  id: string;
  version: string;
  decision: PolicyDecision;
  /** obligations the policy attached (e.g. break-glass review). */
  obligations: Obligation[];
}

/** An obligation the policy attached to its decision, and whether it was discharged. */
export interface Obligation {
  /**
   * obligation id from the policy (e.g. "obl.breakglass-review"). `verify()` treats ids
   * containing "breakglass", "break-glass" or "human-approval" (any case) as human-review
   * obligations, which `fulfilled: true` alone does not discharge.
   */
  id: string;
  /** whether the obligation was discharged at issuance (e.g. human approval recorded). */
  fulfilled: boolean;
  note?: string | undefined;
}

/**
 * Binds an attestation to the exact inputs used (NO PHI). Either a keyed commitment
 * "kc:<64 hex>" (sealed records, inputsCommitmentOf) or a plain "sha256:<64 hex>"
 * (inputsHashOf; safe only when the inputs cannot be guessed).
 */
export interface Binding {
  inputsHash: string; // "kc:…" | "sha256:…"
}

/**
 * Reviewer-signed evidence that a human-review / break-glass obligation was
 * discharged. Bound into the core so the actor signature covers it and it is
 * tamper-evident. Full type + verification live in ../consent/approval.ts; the
 * schema only needs the shape to keep PHI out and the signature intact.
 */
export interface ApprovalRef {
  /** the obligation id this approval discharges (e.g. "obl.breakglass-review"). */
  obligationId: string;
  /** reviewer DID; must not be the actor. */
  reviewer: string;
  /** patient DID; must equal the attestation `subject`. */
  subject: string;
  /** the one action approved; must equal the attestation `action`. */
  action: ActionVerb;
  /** the one record approved; must equal the attestation `resource.drawId`. */
  drawId: number;
  /** pointer to the review record (ticket or case id); must not contain PHI. */
  evidenceRef: string;
  /** RFC3339 time the reviewer approved; the approval is not valid before it. */
  approvedAt: string;
  /** RFC3339 end of the approval's validity; the receipt must be issued before it. */
  expiresAt: string;
  /**
   * per-approval value, covered by `sig`. Issuing services accept each reviewer+nonce once;
   * `verify()` sees one receipt at a time, so it cannot detect reuse across receipts.
   */
  nonce: string;
  /** the reviewer's compact JWS over the canonical approval without `sig`. */
  sig: string;
}

/**
 * When a receipt applies, as RFC3339 timestamps. `verify()` fails a window not ordered
 * `notBefore` ≤ `issuedAt` ≤ `expiresAt` (beyond `clockSkewSeconds`, default 60); a receipt
 * outside its window now fails only the optional `currently-active` check.
 */
export interface TimeWindow {
  /** issuance time; consent is checked as of this instant. */
  issuedAt: string; // RFC3339
  /** start of validity; `issue()` defaults it to `issuedAt`. */
  notBefore: string;
  /** end of validity; `issue()` defaults it to `issuedAt` plus a 3600 s TTL. */
  expiresAt: string;
}

/** PRIMARY proof: inclusion in the issuer's local append-only hash-chained log. */
export interface LogProof {
  logId: string;
  /** 0-based position of the entry in the log. */
  seq: number;
  /** `entryHash` of the previous entry, or `GENESIS_PREV` ("sha256:" + 64 zeros) at `seq` 0. */
  prevHash: string; // "sha256:…"
  /**
   * "sha256:<64 hex>" over the canonical entry: `logId`, `seq`, `prevHash`, the receipt `id`,
   * the hash of its core, and `actorSig`.
   */
  entryHash: string; // "sha256:…"
}

/** OPTIONAL proof: a batched Merkle root notarized to an external witness. */
export interface AnchorProof {
  /** witness the root was published to, e.g. "midnight", "rfc3161" or "signed-notary". */
  network: 'midnight' | 'rfc3161' | (string & {});
  /** "sha256:<64 hex>" Merkle root over a batch of log `entryHash` values. */
  root: string; // "sha256:…"
  /** inclusion proof handle/path tying this entry's hash to the root. */
  inclusion: string;
}

/**
 * Proofs added after signing, outside the signed core: `actorSig` signs the canonical core,
 * and `log` and `anchor` tie the core and signature into the issuer's log and an optional
 * notarized Merkle root. Because the proof itself is unsigned, `validateShape()` rejects any
 * member beyond these fields.
 */
export interface Proof {
  /** PRIMARY: actor signature (EdDSA/RSA) - authenticity + non-repudiation. Compact JWS. */
  actorSig: string;
  /** PRIMARY: inclusion in the local append-only hash-chained log. */
  log: LogProof;
  /** OPTIONAL: present only when a batched Merkle root was notarized. */
  anchor?: AnchorProof;
  /** OPTIONAL: ZK proof handle when a request must be proven without revealing inputs. */
  zk?: string;
}

/**
 * A signed, PHI-free receipt of one access or action. Everything except `proof` is the core:
 * its canonical JSON (an RFC 8785 subset) is what the actor signs into `proof.actorSig` and
 * what the issuer's log entry hashes. `validateShape()` checks structure; `verify()` checks
 * signature, log, anchor, consent, scope, time and policy.
 */
export interface Attestation {
  schema: typeof SCHEMA_ID;
  /** "att_" followed by a 26-character ULID; also the log entry's `attId`. */
  id: string; // ULID, prefixed "att_"
  type: AttestationType;
  actor: Actor;
  /** DID of the patient the record belongs to; equals `actor.did` for patient self-access. */
  subject: string; // did:nxid:…
  resource: ResourceRef;
  action: ActionVerb;
  purpose: PurposeOfUse;
  consent: ConsentRef;
  scope: Scope;
  policy: PolicyRef;
  /** hash or commitment of the inputs used; required when `action` is "derive". */
  binding?: Binding;
  /** reviewer-signed approvals discharging human-review obligations. */
  approvals?: ApprovalRef[];
  time: TimeWindow;
  /** signature and log/anchor proofs; not covered by the signature. */
  proof: Proof;
}

/**
 * The "core" of an attestation = everything the actor signs and the log commits
 * to: the whole object minus `proof`. Canonicalizing the core gives a stable
 * digest independent of how proof fields are later attached.
 */
export type AttestationCore = Omit<Attestation, 'proof'>;

/** Shallow copy of `att` without `proof`: the core the actor signs and the log commits to. */
export function toCore(att: Attestation): AttestationCore {
  const { proof: _proof, ...core } = att;
  return core;
}

// --- structural validation (no PHI can appear; reject anything off-shape) ---

const ROLES = new Set<Role>([
  'SUPER_ADMIN', 'HUB_ADMIN', 'DOCTOR', 'NURSE', 'LAB_TECHNICIAN',
  'PHARMACIST', 'RECEPTIONIST', 'STAFF', 'PATIENT', 'AGENT',
]);
const ACTOR_KINDS = new Set<ActorKind>(['human', 'service', 'agent']);
const TYPES = new Set<AttestationType>(['access', 'action']);
const VERBS = new Set<ActionVerb>(['read', 'write', 'grant', 'revoke', 'derive']);
const PURPOSES = new Set<PurposeOfUse>([
  'treatment', 'payment', 'operations', 'patient-access', 'research',
]);
const METHODS = new Set<ConsentMethod>(['patient-key', 'delegated', 'break-glass']);

/** One structural problem found by `validateShape()`. */
export interface ShapeIssue {
  /** where the problem is, e.g. "proof.log.seq" or "approvals[0].sig"; "$" for a non-object. */
  path: string;
  message: string;
}

function isRfc3339(s: unknown): boolean {
  return typeof s === 'string' && !Number.isNaN(Date.parse(s));
}
function isHashRef(s: unknown): boolean {
  return typeof s === 'string' && /^sha256:[0-9a-f]{64}$/.test(s);
}
const PROOF_FIELDS = ['actorSig', 'log', 'anchor', 'zk'] as const;
const LOG_FIELDS = ['logId', 'seq', 'prevHash', 'entryHash'] as const;
const ANCHOR_FIELDS = ['network', 'root', 'inclusion'] as const;

function isBindingRef(s: unknown): boolean {
  return isHashRef(s) || (typeof s === 'string' && /^kc:[0-9a-f]{64}$/.test(s));
}

/**
 * Validate the structural shape of a parsed object as an Attestation.
 * Returns a list of issues; empty list ⇒ shape is valid. Does NOT check
 * signatures, consent, policy, or time - that is verify()'s job.
 */
export function validateShape(obj: unknown): ShapeIssue[] {
  const issues: ShapeIssue[] = [];
  const push = (path: string, message: string) => issues.push({ path, message });
  if (typeof obj !== 'object' || obj === null) {
    return [{ path: '$', message: 'not an object' }];
  }
  const a = obj as Record<string, any>;

  if (a.schema !== SCHEMA_ID) push('schema', `must be "${SCHEMA_ID}"`);
  if (typeof a.id !== 'string' || !a.id.startsWith('att_')) push('id', 'must be a string ULID prefixed "att_"');
  if (!TYPES.has(a.type)) push('type', 'must be "access" | "action"');

  if (typeof a.actor !== 'object' || a.actor === null) push('actor', 'required object');
  else {
    if (typeof a.actor.did !== 'string' || !a.actor.did.startsWith('did:')) push('actor.did', 'must be a DID');
    if (!ACTOR_KINDS.has(a.actor.kind)) push('actor.kind', 'must be human|service|agent');
    if (!ROLES.has(a.actor.role)) push('actor.role', 'unknown role');
    if (a.actor.onBehalfOf !== undefined && typeof a.actor.onBehalfOf !== 'string') push('actor.onBehalfOf', 'must be a DID string');
  }

  if (typeof a.subject !== 'string' || !a.subject.startsWith('did:')) push('subject', 'must be a patient DID');

  if (typeof a.resource !== 'object' || a.resource === null) push('resource', 'required object');
  else {
    if (typeof a.resource.drawId !== 'number' || !Number.isInteger(a.resource.drawId)) push('resource.drawId', 'must be an integer');
    if (a.resource.recordType !== undefined && typeof a.resource.recordType !== 'string') push('resource.recordType', 'must be a string');
    if (a.resource.fhir !== undefined && !Array.isArray(a.resource.fhir)) push('resource.fhir', 'must be an array');
  }

  if (!VERBS.has(a.action)) push('action', 'unknown action verb');
  if (!PURPOSES.has(a.purpose)) push('purpose', 'unknown HL7 PurposeOfUse code');

  if (typeof a.consent !== 'object' || a.consent === null) push('consent', 'required object');
  else {
    if (typeof a.consent.grantRef !== 'string') push('consent.grantRef', 'required string');
    if (!METHODS.has(a.consent.method)) push('consent.method', 'unknown consent method');
    if (!isRfc3339(a.consent.verifiedAt)) push('consent.verifiedAt', 'must be RFC3339');
  }

  if (typeof a.scope !== 'object' || a.scope === null) push('scope', 'required object');
  else {
    if (!Array.isArray(a.scope.fhir) || a.scope.fhir.length === 0) push('scope.fhir', 'non-empty array required (deny-all by default)');
    if (typeof a.scope.minimumNecessary !== 'boolean') push('scope.minimumNecessary', 'must be boolean');
  }

  if (typeof a.policy !== 'object' || a.policy === null) push('policy', 'required object');
  else {
    if (typeof a.policy.id !== 'string') push('policy.id', 'required string');
    if (typeof a.policy.version !== 'string') push('policy.version', 'required string');
    if (a.policy.decision !== 'permit' && a.policy.decision !== 'deny') push('policy.decision', 'permit|deny');
    if (!Array.isArray(a.policy.obligations)) push('policy.obligations', 'must be an array');
    else {
      // Index loop, not forEach: forEach skips holes in a sparse array, which verify() would
      // later read as undefined.
      for (let i = 0; i < a.policy.obligations.length; i++) {
        const o = a.policy.obligations[i];
        if (typeof o !== 'object' || o === null || typeof o.id !== 'string' || typeof o.fulfilled !== 'boolean') {
          push(`policy.obligations[${i}]`, 'must be { id: string, fulfilled: boolean }');
        }
      }
    }
  }

  if (a.binding !== undefined) {
    if (typeof a.binding !== 'object' || a.binding === null || !isBindingRef(a.binding.inputsHash)) {
      push('binding.inputsHash', 'must be "kc:<64 hex>" or "sha256:<64 hex>"');
    }
  }

  if (a.approvals !== undefined) {
    if (!Array.isArray(a.approvals)) push('approvals', 'must be an array');
    else {
      const APPROVAL_FIELDS = new Set(['obligationId', 'reviewer', 'subject', 'action', 'drawId', 'evidenceRef', 'approvedAt', 'expiresAt', 'nonce', 'sig']);
      Array.from(a.approvals as unknown[]).forEach((ap: any, i: number) => {
        const at = `approvals[${i}]`;
        if (typeof ap !== 'object' || ap === null) { push(at, 'required object'); return; }
        for (const f of ['obligationId', 'reviewer', 'subject', 'evidenceRef', 'nonce', 'sig']) {
          if (typeof ap[f] !== 'string' || ap[f].length === 0) push(`${at}.${f}`, 'required non-empty string');
        }
        if (!isRfc3339(ap.approvedAt)) push(`${at}.approvedAt`, 'must be RFC3339');
        if (!isRfc3339(ap.expiresAt)) push(`${at}.expiresAt`, 'must be RFC3339');
        if (!VERBS.has(ap.action)) push(`${at}.action`, `must be one of ${[...VERBS].join('|')}`);
        if (!Number.isSafeInteger(ap.drawId)) push(`${at}.drawId`, 'must be an integer');
        if (typeof ap.reviewer === 'string' && !ap.reviewer.startsWith('did:')) push(`${at}.reviewer`, 'must be a DID');
        // PHI hygiene: no fields beyond the fixed approval shape may appear.
        for (const k of Object.keys(ap)) {
          if (!APPROVAL_FIELDS.has(k)) push(`${at}.${k}`, 'unexpected field (approvals carry no free-form data)');
        }
      });
    }
  }
  // A derivation MUST bind the exact inputs it consumed (no PHI, just a hash).
  // Other actions (grant/revoke) have no "inputs"; write/read may bind the content
  // hash but are not required to.
  if (a.action === 'derive' && a.binding === undefined) {
    push('binding', 'derive attestations must bind inputsHash');
  }

  if (typeof a.time !== 'object' || a.time === null) push('time', 'required object');
  else {
    if (!isRfc3339(a.time.issuedAt)) push('time.issuedAt', 'must be RFC3339');
    if (!isRfc3339(a.time.notBefore)) push('time.notBefore', 'must be RFC3339');
    if (!isRfc3339(a.time.expiresAt)) push('time.expiresAt', 'must be RFC3339');
  }

  // The proof is not covered by the actor signature, so it may hold only the fixed fields
  // verify() checks: an extra member would ride along unauthenticated on a valid receipt.
  const onlyFields = (obj: object, allowed: readonly string[], at: string) => {
    for (const k of Object.keys(obj)) {
      if (!allowed.includes(k)) push(`${at}.${k}`, 'unexpected field (proofs are unsigned and carry no free-form data)');
    }
  };
  if (typeof a.proof !== 'object' || a.proof === null) push('proof', 'required object');
  else {
    onlyFields(a.proof, PROOF_FIELDS, 'proof');
    if (typeof a.proof.actorSig !== 'string' || a.proof.actorSig.length === 0) push('proof.actorSig', 'required compact JWS');
    if (typeof a.proof.log !== 'object' || a.proof.log === null) push('proof.log', 'required object');
    else {
      onlyFields(a.proof.log, LOG_FIELDS, 'proof.log');
      if (typeof a.proof.log.logId !== 'string') push('proof.log.logId', 'required string');
      if (typeof a.proof.log.seq !== 'number') push('proof.log.seq', 'required number');
      if (!isHashRef(a.proof.log.prevHash)) push('proof.log.prevHash', 'must be "sha256:<64 hex>"');
      if (!isHashRef(a.proof.log.entryHash)) push('proof.log.entryHash', 'must be "sha256:<64 hex>"');
    }
    if (a.proof.anchor !== undefined) {
      if (typeof a.proof.anchor !== 'object' || a.proof.anchor === null) push('proof.anchor', 'must be an object');
      else {
        onlyFields(a.proof.anchor, ANCHOR_FIELDS, 'proof.anchor');
        if (typeof a.proof.anchor.network !== 'string') push('proof.anchor.network', 'required string');
        if (!isHashRef(a.proof.anchor.root)) push('proof.anchor.root', 'must be "sha256:<64 hex>"');
        if (typeof a.proof.anchor.inclusion !== 'string') push('proof.anchor.inclusion', 'required string');
      }
    }
    if (a.proof.zk !== undefined && typeof a.proof.zk !== 'string') push('proof.zk', 'must be a string');
  }

  return issues;
}
