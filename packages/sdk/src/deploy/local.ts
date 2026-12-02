import crypto from 'node:crypto';
import { InMemoryDidResolver } from '../identity/did.js';
import { MemoryLogStore, FileLogStore, type LogStore } from '../log/store.js';
import {
  InMemoryGrantStore,
  type Grant,
  grantRefFor,
  signGrant,
} from '../consent/grant.js';
import { InMemoryPolicyRegistry, DEFAULT_POLICY, type Policy } from '../policy/policy.js';
import { LocalRecordSource, TransportRecorder, type RecordHandle } from '../client/adapters.js';
import { NexiFuse } from '../client/nexifuse.js';
import { InMemoryApprovalNonceStore, type ApprovalNonceStore, type ReviewerAuthority } from '../consent/approval.js';
import {
  type Signer,
  LocalKeySigner,
  generateEd25519Signer,
  ed25519FromSeed,
} from '../crypto/signer.js';
import type { Role, ActorKind, PurposeOfUse, ConsentMethod, Actor } from '../schema/attestation.js';
import type { Rng } from '../crypto/ulid.js';

/**
 * A fully wired in-memory NexiFuse deployment. This is the on-prem stack collapsed
 * into one process for tests, demos, deterministic vectors, and the CLI's local
 * mode. Swapping any piece (DID resolver -> Core registry, record source -> Hub HTTP,
 * grant store -> Midnight) requires no engine changes.
 */
export interface RegisteredIdentity {
  did: string;
  kid: string;
  signer: Signer;
  role: Role;
  kind: ActorKind;
}

/**
 * What `createLocalDeployment` returns: its shared stores, resolver, and record source, plus
 * helpers to register identities, add records, issue patient-signed grants, and build a
 * `NexiFuse` client on top of them.
 */
export interface LocalDeployment {
  resolver: InMemoryDidResolver;
  log: LogStore;
  grants: InMemoryGrantStore;
  policies: InMemoryPolicyRegistry;
  recordSource: LocalRecordSource;
  transport: TransportRecorder;
  policyDoc: Policy;
  /**
   * Reviewer DIDs whose signed approvals the deployment's clients accept. Add to it to
   * authorize a reviewer; it starts with `opts.authorizedReviewers`. Used approvals are
   * remembered across all clients of the deployment.
   */
  authorizedReviewers: Set<string>;
  /**
   * Who may approve, as the deployment's clients check it: listed in `authorizedReviewers`
   * AND registered here as a human. An agent or service identity never counts as a reviewer,
   * even if listed. Pass it to `verify()` as `authorizedReviewers`.
   */
  reviewerAuthority: ReviewerAuthority;
  registerIdentity(opts: { did: string; role: Role; kind: ActorKind; seed?: string }): RegisteredIdentity;
  putRecord(rec: RecordHandle): void;
  issueGrant(opts: {
    patient: RegisteredIdentity;
    grantee: string;
    drawId: number;
    scope: string[];
    purpose: PurposeOfUse[];
    method?: ConsentMethod;
    issuedAt?: string;
    expiresAt?: string;
  }): Promise<Grant>;
  clientFor(identity: RegisteredIdentity, opts?: { clock?: () => Date; ulidRng?: Rng; actor?: Partial<Actor> }): NexiFuse;
}

function makeSigner(did: string, seed?: string): { signer: LocalKeySigner; publicKey: crypto.KeyObject; kid: string } {
  const kid = `${did}#key-1`;
  if (seed) {
    const seedBuf = crypto.createHash('sha256').update(seed).digest(); // 32 bytes
    const { signer, publicKey } = ed25519FromSeed(seedBuf, kid);
    return { signer, publicKey, kid };
  }
  const { signer, publicKey } = generateEd25519Signer(kid);
  return { signer, publicKey, kid };
}

/**
 * Builds a `LocalDeployment` for tests, demos, and the CLI's local mode. Everything is in
 * memory, except that `logFile` puts the log in a `FileLogStore` at that path. `registerIdentity`
 * keeps an Ed25519 key in-process (derived from the SHA-256 of `seed` when given), so it throws
 * under `NODE_ENV=production` unless `NEXIFUSE_ALLOW_LOCAL_KEYS=1`.
 */
export function createLocalDeployment(opts?: {
  logFile?: string;
  policyDoc?: Policy;
  logId?: string;
  /** reviewer DIDs whose signed approvals the deployment's clients accept. */
  authorizedReviewers?: Iterable<string>;
  /** where used approvals are remembered; defaults to memory, shared by every client. */
  approvalNonces?: ApprovalNonceStore;
}): LocalDeployment {
  const policyDoc = opts?.policyDoc ?? DEFAULT_POLICY;
  const resolver = new InMemoryDidResolver();
  const log: LogStore = opts?.logFile
    ? new FileLogStore(opts.logId ?? 'hub-local', opts.logFile)
    : new MemoryLogStore(opts?.logId ?? 'hub-local');
  const grants = new InMemoryGrantStore();
  const policies = new InMemoryPolicyRegistry([policyDoc]);
  const recordSource = new LocalRecordSource();
  const transport = new TransportRecorder();

  const signers = new Map<string, Signer>();
  const authorizedReviewers = new Set<string>(opts?.authorizedReviewers ?? []);
  const kinds = new Map<string, ActorKind>();
  const reviewerAuthority: ReviewerAuthority = (did) => authorizedReviewers.has(did) && kinds.get(did) === 'human';
  // One store for every client, so an approval used through one client is refused by the
  // others. Clients here may run on fixed or past clocks, so it never forgets a key.
  const approvalNonces = opts?.approvalNonces ?? new InMemoryApprovalNonceStore(() => new Date(0));

  const dep: LocalDeployment = {
    resolver,
    log,
    grants,
    policies,
    recordSource,
    transport,
    policyDoc,
    authorizedReviewers,
    reviewerAuthority,
    registerIdentity({ did, role, kind, seed }) {
      const { signer, publicKey, kid } = makeSigner(did, seed);
      resolver.registerKey(did, kid, publicKey, 'EdDSA');
      signers.set(did, signer);
      kinds.set(did, kind);
      return { did, kid, signer, role, kind };
    },
    putRecord(rec) {
      recordSource.put(rec);
    },
    async issueGrant({ patient, grantee, drawId, scope, purpose, method, issuedAt, expiresAt }) {
      const base: Grant = {
        grantRef: grantRefFor(drawId, grantee),
        subject: patient.did,
        grantee,
        resource: { drawId },
        scope: { fhir: scope },
        purpose,
        method: method ?? 'patient-key',
        issuedAt: issuedAt ?? new Date(0).toISOString(),
        ...(expiresAt ? { expiresAt } : {}),
      };
      const signed = await signGrant(base, patient.signer);
      return grants.grant(signed);
    },
    clientFor(identity, o) {
      const actor: Actor = {
        did: identity.did,
        kind: o?.actor?.kind ?? identity.kind,
        role: o?.actor?.role ?? identity.role,
        ...(o?.actor?.onBehalfOf ? { onBehalfOf: o.actor.onBehalfOf } : {}),
      };
      return new NexiFuse({
        hub: 'https://hub.local',
        identity: identity.did,
        signer: identity.signer,
        actor,
        log,
        grants,
        resolver,
        recordSource,
        policies,
        policyDoc,
        transport,
        authorizedReviewers: reviewerAuthority,
        approvalNonces,
        ...(o?.clock ? { clock: o.clock } : {}),
        ...(o?.ulidRng ? { ulidRng: o.ulidRng } : {}),
      });
    },
  };
  return dep;
}
