/**
 * CLI workspace persistence. Collapses the on-prem stack into a local directory so
 * `nxf` is runnable end-to-end (air-gap friendly). This is a local development
 * setup: a connection to a production Hub (Vault-held identities, remote grant and
 * DID stores) is not implemented in this release.
 *
 * NOTE: importing the engine from source for zero-build dev. The published CLI
 * depends on the compiled @nexifuse/sdk package.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createLocalDeployment,
  type LocalDeployment,
  type RegisteredIdentity,
  type Grant,
  type RecordHandle,
  type Attestation,
  type Role,
  type ActorKind,
  type ApprovalNonceStore,
} from '../../sdk/src/index.js';

export interface CliConfig {
  hub?: string;
  identity?: string; // selected actor DID (or a Vault ref in prod)
  policy?: { id: string; version: string };
  /** reviewer DIDs whose signed approvals this workspace accepts (`nxf reviewers --add`). */
  reviewers?: string[];
}

export interface IdentitySeed {
  did: string;
  role: Role;
  kind: ActorKind;
  seed: string;
}

interface State {
  config: CliConfig;
  identities: IdentitySeed[];
  records: RecordHandle[];
  grants: Grant[];
}

const DEFAULT_STATE: State = { config: {}, identities: [], records: [], grants: [] };

export class Workspace {
  readonly home: string;
  readonly #stateFile: string;
  readonly #logFile: string;
  readonly #attDir: string;
  #state: State;

  constructor(home?: string) {
    this.home = home ?? process.env.NEXIFUSE_HOME ?? path.join(os.homedir(), '.nexifuse');
    fs.mkdirSync(this.home, { recursive: true });
    this.#stateFile = path.join(this.home, 'state.json');
    this.#logFile = path.join(this.home, 'audit.jsonl');
    this.#attDir = path.join(this.home, 'attestations');
    fs.mkdirSync(this.#attDir, { recursive: true });
    this.#state = fs.existsSync(this.#stateFile)
      ? (JSON.parse(fs.readFileSync(this.#stateFile, 'utf8')) as State)
      : structuredClone(DEFAULT_STATE);
  }

  get config(): CliConfig {
    return this.#state.config;
  }
  get logFile(): string {
    return this.#logFile;
  }
  get identities(): IdentitySeed[] {
    return this.#state.identities;
  }

  save(): void {
    fs.writeFileSync(this.#stateFile, JSON.stringify(this.#state, null, 2) + '\n');
  }

  setConfig(patch: Partial<CliConfig>): void {
    this.#state.config = { ...this.#state.config, ...patch };
    this.save();
  }

  addIdentity(id: IdentitySeed): void {
    if (!this.#state.identities.find((i) => i.did === id.did)) {
      this.#state.identities.push(id);
      this.save();
    }
  }
  addRecord(rec: RecordHandle): void {
    this.#state.records = this.#state.records.filter((r) => r.drawId !== rec.drawId).concat(rec);
    this.save();
  }
  addGrant(g: Grant): void {
    // Append every version. Replacing by grantRef would destroy history that verify()
    // needs via getAt (historical receipts bind the consent active at issuance).
    this.#state.grants.push(g);
    this.save();
  }

  saveAttestation(att: Attestation): string {
    const file = path.join(this.#attDir, `${att.id}.json`);
    fs.writeFileSync(file, JSON.stringify(att, null, 2) + '\n');
    return file;
  }
  listAttestations(): Attestation[] {
    return fs
      .readdirSync(this.#attDir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => JSON.parse(fs.readFileSync(path.join(this.#attDir, f), 'utf8')) as Attestation);
  }

  /** Rebuild a live deployment from persisted state (identities, records, grants, log). */
  async hydrate(): Promise<{ dep: LocalDeployment; byDid: Map<string, RegisteredIdentity> }> {
    const dep = createLocalDeployment({
      logFile: this.#logFile,
      logId: this.deriveLogId(),
      authorizedReviewers: this.#state.config.reviewers ?? [],
      approvalNonces: this.approvalNonceStore(),
    });
    const byDid = new Map<string, RegisteredIdentity>();
    for (const id of this.#state.identities) {
      const reg = dep.registerIdentity({ did: id.did, role: id.role, kind: id.kind, seed: id.seed });
      byDid.set(id.did, reg);
    }
    for (const rec of this.#state.records) dep.putRecord(rec);
    for (const g of this.#state.grants) await dep.grants.grant(g); // already patient-signed
    return { dep, byDid };
  }

  /**
   * Used approvals, one file each under used-approvals/. Creating the file is atomic
   * ('wx'), so two nxf or nexifuse-mcp processes on this workspace cannot both use the
   * same approval. Entries are never removed.
   */
  approvalNonceStore(): ApprovalNonceStore {
    const dir = path.join(this.home, 'used-approvals');
    fs.mkdirSync(dir, { recursive: true });
    return {
      consume(key: string, expiresAt: string): boolean {
        const file = path.join(dir, crypto.createHash('sha256').update(key).digest('hex'));
        try {
          fs.writeFileSync(file, `${expiresAt}\n`, { flag: 'wx' });
          return true;
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
          throw e;
        }
      },
    };
  }

  deriveLogId(): string {
    const h = (this.#state.config.hub ?? 'hub-local').replace(/[^a-z0-9]/gi, '-').slice(0, 24);
    return `hub-${h}`;
  }
}
