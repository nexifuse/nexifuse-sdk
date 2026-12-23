#!/usr/bin/env node
/**
 * nxf - the NexiFuse CLI. A thin adapter over @nexifuse/sdk: ops, CI/CD gates,
 * and security reviewers. Exit codes are CI-friendly (0 = compliant).
 *
 *   nxf login   --hub <url> --identity <ref>
 *   nxf demo                                  # seed a local patient/agent/record/grant
 *   nxf access  --subject <did> --draw <n> --type <t> --purpose <p> --scope <csv> [--as <did>] [--out <file>] [--approval <signed.json,>]
 *   nxf attest  action --subject <did> --draw <n> --action derive --purpose <p> --inputs-file <f> [--commit-key-env <VAR>] [--as <did>] [--scope csv]
 *   nxf attest  verify <attestation.json>     # exit 0 = compliant
 *   nxf audit   tail [--record <n>] [--json]
 *   nxf policy  lint <policy.json>
 *   nxf doctor
 */
import fs from 'node:fs';
import { Workspace } from './workspace.js';
import {
  verify,
  lintPolicy,
  inputsHashOf,
  inputsCommitmentOf,
  createLocalDeployment,
  DEFAULT_POLICY,
  type Attestation,
  type PurposeOfUse,
  type VerificationContext,
} from '../../sdk/src/index.js';

// ---- tiny arg parser ----
interface Args {
  _: string[];
  flags: Record<string, string | boolean>;
}
function parse(argv: string[]): Args {
  const _: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else flags[key] = true;
    } else _.push(a);
  }
  return { _, flags };
}

const C = {
  ok: (s: string) => `\x1b[32m${s}\x1b[0m`,
  bad: (s: string) => `\x1b[31m${s}\x1b[0m`,
  dim: (s: string) => `\x1b[2m${s}\x1b[0m`,
  bold: (s: string) => `\x1b[1m${s}\x1b[0m`,
};

function die(msg: string, code = 1): never {
  console.error(C.bad('error: ') + msg);
  process.exit(code);
}

function printVerdict(v: Awaited<ReturnType<typeof verify>>): void {
  console.log(v.ok ? C.ok('VERDICT: permit') : C.bad('VERDICT: deny'));
  for (const c of v.checks) {
    const mark = c.ok ? C.ok('pass') : C.bad('FAIL');
    console.log(`  ${mark}  ${c.name} ${C.dim(`(${c.severity})`)} ${c.reason ? C.dim('- ' + c.reason) : ''}`);
  }
}

async function ctxFor(ws: Workspace): Promise<{ ctx: VerificationContext; logAll: () => Promise<any> }> {
  const { dep } = await ws.hydrate();
  return {
    ctx: {
      didResolver: dep.resolver,
      grants: dep.grants,
      policies: dep.policies,
      logSegment: await dep.log.all(),
      authorizedReviewers: dep.reviewerAuthority,
      now: new Date(),
    },
    logAll: () => dep.log.all(),
  };
}

async function main() {
  const { _, flags } = parse(process.argv.slice(2));
  const cmd = _[0];
  const ws = new Workspace(typeof flags.home === 'string' ? flags.home : undefined);

  switch (cmd) {
    case 'login': {
      const hub = String(flags.hub ?? '');
      const identity = String(flags.identity ?? '');
      if (!hub) die('--hub is required');
      ws.setConfig({ hub, ...(identity ? { identity } : {}) });
      console.log(C.ok('logged in'), `hub=${hub}`, identity ? `identity=${identity}` : '');
      break;
    }

    case 'demo': {
      const { dep } = await ws.hydrate();
      const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human', seed: 'demo-p1' });
      const agent = dep.registerIdentity({ did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT', kind: 'agent', seed: 'demo-a1' });
      const doctor = dep.registerIdentity({ did: 'did:nxid:41acee86-75c5-55f0-8dde-1f32bf80831e', role: 'DOCTOR', kind: 'human', seed: 'demo-dr' });
      ws.addIdentity({ did: patient.did, role: 'PATIENT', kind: 'human', seed: 'demo-p1' });
      ws.addIdentity({ did: agent.did, role: 'AGENT', kind: 'agent', seed: 'demo-a1' });
      ws.addIdentity({ did: doctor.did, role: 'DOCTOR', kind: 'human', seed: 'demo-dr' });
      const rec = { drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(demo labs - never leaves the Hub)' };
      dep.putRecord(rec);
      ws.addRecord(rec);
      const grant = await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });
      ws.addGrant(grant);
      if (!ws.config.identity) ws.setConfig({ identity: agent.did });
      console.log(C.ok('demo seeded:'));
      console.log(`  patient ${patient.did}`);
      console.log(`  agent   ${agent.did}  ${C.dim('(default identity)')}`);
      console.log(`  doctor  ${doctor.did}`);
      console.log(`  record  draw:1423 (laboratory)`);
      console.log(`  grant   ${grant.grantRef}  scope=[Observation] purpose=[treatment]`);
      console.log(C.dim('\nTry: nxf access --subject did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3 --draw 1423 --type laboratory --purpose treatment --scope Observation'));
      break;
    }

    case 'access': {
      const subject = String(flags.subject ?? die('--subject required'));
      const draw = Number(flags.draw ?? die('--draw required'));
      const purpose = String(flags.purpose ?? 'treatment') as PurposeOfUse;
      const scope = String(flags.scope ?? '').split(',').filter(Boolean);
      if (scope.length === 0) die('--scope is required (default is deny-all)');
      const asDid = String(flags.as ?? ws.config.identity ?? die('no --as and no logged-in identity'));
      const approvalFiles = String(flags.approval ?? flags.approvals ?? '').split(',').filter(Boolean);
      const signedApprovals = approvalFiles.map((f) => {
        if (!fs.existsSync(f)) die(`approval file not found: ${f}`);
        return JSON.parse(fs.readFileSync(f, 'utf8'));
      });

      const { dep, byDid } = await ws.hydrate();
      const reg = byDid.get(asDid) ?? die(`identity ${asDid} not known locally (run: nxf demo)`);
      const nxf = dep.clientFor(reg);
      try {
        const { record, attestation } = await nxf.access({
          subject,
          resource: { drawId: draw, recordType: typeof flags.type === 'string' ? flags.type : undefined, fhir: scope },
          purpose,
          scope: { fhir: scope },
          ...(signedApprovals.length ? { signedApprovals } : {}),
        });
        const file = ws.saveAttestation(attestation);
        if (typeof flags.out === 'string') {
          fs.writeFileSync(flags.out, record.ciphertext);
          console.log(C.dim(`record (encrypted) -> ${flags.out}`));
        }
        console.log(C.ok('access granted'), `attestation ${attestation.id}`);
        console.log(C.dim(`saved -> ${file}`));
        const v = await nxf.selfVerify(attestation);
        printVerdict(v);
        process.exit(v.ok ? 0 : 1);
      } catch (e) {
        die(`access denied: ${(e as Error).message}`);
      }
      break;
    }

    case 'attest': {
      const sub = _[1];
      if (sub === 'verify') {
        const file = _[2];
        if (!file) die('usage: nxf attest verify <attestation.json>');
        if (!fs.existsSync(file)) die(`no such attestation file: "${file}" (check $NEXIFUSE_HOME and that it exists)`);
        let att: Attestation;
        try {
          att = JSON.parse(fs.readFileSync(file, 'utf8')) as Attestation;
        } catch (e) {
          die(`not valid JSON: ${file} (${(e as Error).message})`);
        }
        const { ctx } = await ctxFor(ws);
        const v = await verify(att, ctx);
        printVerdict(v);
        process.exit(v.ok ? 0 : 1);
      } else if (sub === 'action') {
        const draw = Number(flags.draw ?? die('--draw required'));
        const action = String(flags.action ?? 'derive') as any;
        const purpose = String(flags.purpose ?? 'treatment') as PurposeOfUse;
        const scope = String(flags.scope ?? 'Observation').split(',').filter(Boolean);
        const subject = typeof flags.subject === 'string' && flags.subject ? flags.subject : die('--subject required (the patient DID whose consent is checked)');
        const inputsFile = String(flags['inputs-file'] ?? die('--inputs-file required (its hash binds the claim)'));
        // --commit-key-env names an env var holding the operator's commitment key (kept off
        // argv and shell history). With it the receipt carries a keyed "kc:" commitment that
        // cannot be tested against guessed inputs; without it, a plain sha256.
        const keyVar = typeof flags['commit-key-env'] === 'string' ? flags['commit-key-env'] : undefined;
        const commitKey = keyVar ? (process.env[keyVar] ?? die(`env var ${keyVar} is not set`)) : undefined;
        const inputsBytes = fs.readFileSync(inputsFile);
        let inputsHash: string;
        try {
          inputsHash = commitKey ? inputsCommitmentOf(inputsBytes, commitKey) : inputsHashOf(inputsBytes);
        } catch (e) {
          die(`cannot bind inputs: ${(e as Error).message}`);
        }
        const asDid = String(flags.as ?? ws.config.identity ?? die('no identity'));
        const { dep, byDid } = await ws.hydrate();
        const reg = byDid.get(asDid) ?? die(`identity ${asDid} unknown`);
        const nxf = dep.clientFor(reg);
        try {
          const att = await nxf.attest({ action, resource: { drawId: draw }, purpose, scope: { fhir: scope }, subject, inputsHash });
          const f = ws.saveAttestation(att);
          console.log(C.ok('attested'), att.id, C.dim(`(binds ${inputsHash.slice(0, 23)}…)`));
          if (!commitKey) console.log(C.dim('plain sha256 binding - use --commit-key-env <VAR> if the inputs could be guessed'));
          console.log(C.dim(`saved -> ${f}`));
        } catch (e) {
          die(`attest failed: ${(e as Error).message}`);
        }
      } else {
        die('usage: nxf attest <verify|action>');
      }
      break;
    }

    case 'audit': {
      const sub = _[1];
      if (sub !== 'tail') die('usage: nxf audit tail [--record <n>] [--json]');
      const { logAll } = await ctxFor(ws);
      const entries = await logAll();
      const record = flags.record !== undefined ? Number(flags.record) : undefined;
      let atts = ws.listAttestations();
      if (record !== undefined) atts = atts.filter((a) => a.resource.drawId === record);
      const byId = new Map(atts.map((a) => [a.id, a]));
      const rows = entries.filter((e: any) => record === undefined || byId.has(e.attId));
      if (flags.json) {
        console.log(JSON.stringify(rows, null, 2));
      } else {
        console.log(C.bold(`audit log (${ws.deriveLogId()})${record !== undefined ? ` - record draw:${record}` : ''}`));
        for (const e of rows) {
          const att = byId.get(e.attId);
          const desc = att ? `${att.actor.did} ${att.action} draw:${att.resource.drawId} (${att.purpose})` : C.dim('(attestation not stored locally)');
          console.log(`  ${C.dim(`#${e.seq}`)} ${e.attId}  ${desc}`);
          console.log(`     ${C.dim(`entryHash ${e.entryHash.slice(0, 23)}…  prev ${e.prevHash.slice(0, 16)}…`)}`);
        }
        const chain = await (await ws.hydrate()).dep.log.verify();
        console.log(chain.ok ? C.ok('chain intact ✓') : C.bad(`chain BROKEN at seq ${chain.brokenAt}: ${chain.reason}`));
      }
      break;
    }

    case 'policy': {
      const sub = _[1];
      if (sub !== 'lint') die('usage: nxf policy lint <policy.json>');
      const file = _[2] ?? die('policy file required');
      const obj = JSON.parse(fs.readFileSync(file, 'utf8'));
      const issues = lintPolicy(obj);
      if (issues.length === 0) {
        console.log(C.ok('policy OK'), C.dim(`${obj.id}@${obj.version}, ${obj.rules?.length ?? 0} rules`));
      } else {
        for (const i of issues) {
          const tag = i.level === 'error' ? C.bad('error') : `\x1b[33mwarn\x1b[0m`;
          console.log(`  ${tag} ${i.path}: ${i.message}`);
        }
      }
      process.exit(issues.some((i) => i.level === 'error') ? 1 : 0);
      break;
    }

    case 'doctor': {
      console.log(C.bold('nxf doctor - preflight'));
      const checks: { name: string; ok: boolean; note?: string | undefined }[] = [];
      checks.push({ name: 'NEXIFUSE_HOME writable', ok: fs.existsSync(ws.home), note: ws.home });
      checks.push({ name: 'hub configured', ok: !!ws.config.hub, note: ws.config.hub ?? 'run: nxf login --hub <url>' });
      checks.push({ name: 'identity selected', ok: !!ws.config.identity, note: ws.config.identity ?? 'run: nxf demo or nxf login --identity' });
      try {
        const { dep, byDid } = await ws.hydrate();
        const idOk = ws.config.identity ? byDid.has(ws.config.identity) : ws.identities.length > 0;
        checks.push({ name: 'signing identity resolvable', ok: idOk, note: idOk ? 'key derivable' : 'unknown identity' });
        const chain = await dep.log.verify();
        checks.push({ name: 'audit log chain intact', ok: chain.ok, note: chain.ok ? `${(await dep.log.all()).length} entries` : `broken at ${chain.brokenAt}` });
        const pol = ws.config.policy ?? { id: DEFAULT_POLICY.id, version: DEFAULT_POLICY.version };
        checks.push({ name: 'policy known', ok: !!dep.policies.get(pol.id, pol.version), note: `${pol.id}@${pol.version}` });
      } catch (e) {
        checks.push({ name: 'hydrate workspace', ok: false, note: (e as Error).message });
      }
      checks.push({ name: 'clock', ok: true, note: new Date().toISOString() });
      for (const c of checks) console.log(`  ${c.ok ? C.ok('✓') : C.bad('✗')} ${c.name} ${c.note ? C.dim('- ' + c.note) : ''}`);
      process.exit(checks.every((c) => c.ok) ? 0 : 1);
      break;
    }

    case 'selftest': {
      // Self-contained happy-path + fail-closed check in an in-memory deployment.
      // Touches no workspace state; prints one green/red summary. CI-friendly.
      console.log(C.bold('nxf selftest'));
      const results: { name: string; ok: boolean; note?: string | undefined }[] = [];
      const step = (name: string, ok: boolean, note?: string) => results.push({ name, ok, note });
      try {
        const dep = createLocalDeployment();
        const patient = dep.registerIdentity({ did: 'did:nxid:8e57bb5a-891c-5ad0-9d0c-aa1c48f63cec', role: 'PATIENT', kind: 'human', seed: 'self-p' });
        const agent = dep.registerIdentity({ did: 'did:nxid:fd24e7ff-da2c-57a3-b831-51071b48ccab', role: 'AGENT', kind: 'agent', seed: 'self-a' });
        dep.putRecord({ drawId: 1, recordType: 'laboratory', ciphertext: 'ENC(selftest)' });
        await dep.issueGrant({ patient, grantee: agent.did, drawId: 1, scope: ['Observation'], purpose: ['treatment'] });
        const client = dep.clientFor(agent);
        const vctx = async (): Promise<VerificationContext> => ({ didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all(), now: new Date() });

        const { record, attestation } = await client.access({ subject: patient.did, resource: { drawId: 1, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });
        step('access mints an attestation', !!attestation.id);
        step('record stays encrypted (no PHI in attestation)', !JSON.stringify(attestation).includes('ENC(') && record.ciphertext.startsWith('ENC('));

        const good = await verify(attestation, await vctx());
        step('valid attestation verifies (permit)', good.ok, good.ok ? undefined : good.reasons.join('; '));

        const tampered = JSON.parse(JSON.stringify(attestation)) as Attestation;
        tampered.purpose = 'research';
        const bad = await verify(tampered, await vctx());
        step('tampered attestation fails closed (deny)', !bad.ok);

        const chain = await dep.log.verify();
        step('audit log chain intact', chain.ok, chain.ok ? undefined : `broken at ${chain.brokenAt}`);

        step('policy lint accepts a good policy', lintPolicy({ id: 'p', version: '1', default: 'deny', rules: [{ id: 'r', effect: 'permit' }] }).filter((i) => i.level === 'error').length === 0);
        step('policy lint rejects a bad policy', lintPolicy({ id: 'p', version: '1', default: 'permit', rules: [{ id: 'r', effect: 'nope' }, { id: 'r', effect: 'permit' }] }).some((i) => i.level === 'error'));

        let denied = false;
        try { await client.access({ subject: patient.did, resource: { drawId: 999, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } }); } catch { denied = true; }
        step('access with no grant is denied (fail closed)', denied);
      } catch (e) {
        step('selftest ran without crashing', false, (e as Error).message);
      }
      for (const r of results) console.log(`  ${r.ok ? C.ok('PASS') : C.bad('FAIL')}  ${r.name}${r.note ? C.dim('  - ' + r.note) : ''}`);
      const allOk = results.length > 0 && results.every((r) => r.ok);
      console.log(allOk ? C.ok(`\n✓ selftest passed (${results.length} checks)`) : C.bad(`\n✗ selftest failed`));
      process.exit(allOk ? 0 : 1);
      break;
    }

    case 'reviewers': {
      // Who may approve high-risk actions in this workspace: human identities only.
      // Approvals signed by anyone else - an agent included - are refused.
      const list = new Set(ws.config.reviewers ?? []);
      const add = typeof flags.add === 'string' ? flags.add : undefined;
      const remove = typeof flags.remove === 'string' ? flags.remove : undefined;
      if (add) {
        if (!add.startsWith('did:')) die('--add needs a DID');
        const known = ws.identities.find((i) => i.did === add);
        if (known && known.kind !== 'human') die(`${add} is a${known.kind === 'agent' ? 'n' : ''} ${known.kind}, not a human: it cannot be a reviewer`);
        if (!known) console.log(C.dim(`note: ${add} is not a known identity here; it counts only once registered as a human`));
        list.add(add);
      }
      if (remove) list.delete(remove);
      if (add || remove) ws.setConfig({ reviewers: [...list] });
      if (list.size === 0) console.log(C.dim('no reviewers: every signed approval is refused'));
      for (const d of list) console.log(d);
      break;
    }

    case 'whoami': {
      console.log('hub     ', ws.config.hub ?? C.dim('(none)'));
      console.log('identity', ws.config.identity ?? C.dim('(none)'));
      console.log('identities known:');
      for (const i of ws.identities) console.log(`  ${i.did}  ${C.dim(i.role)}`);
      break;
    }

    case undefined:
    case 'help':
    case '--help':
      console.log(`nxf - NexiFuse CLI

  login    --hub <url> [--identity <ref>]
  demo                                       seed a local patient/agent/record/grant
  access   --subject <did> --draw <n> --type <t> --purpose <p> --scope <csv> [--as <did>] [--out <f>] [--approval <signed.json,>]
  attest   action --draw <n> --action <a> --purpose <p> --inputs-file <f> [--commit-key-env <VAR>] [--as <did>] [--scope <csv>] [--subject <did>]
  attest   verify <attestation.json>         exit 0 = compliant (CI gate)
  audit    tail [--record <n>] [--json]
  policy   lint <policy.json>
  doctor                                     preflight checks
  selftest                                   in-memory happy-path + fail-closed check (exit 0 = healthy)
  reviewers [--add <did>] [--remove <did>]  who may sign approvals for high-risk actions
  whoami

Records and PHI never leave the Hub. Attestations carry refs/hashes/codes only.`);
      break;

    default:
      die(`unknown command "${cmd}". Try: nxf help`);
  }
}

main().catch((e) => die(e?.stack ?? String(e)));
