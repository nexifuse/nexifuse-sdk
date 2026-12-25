/**
 * attest() must check consent on every call. It used to skip the grant when `subject` was
 * left out, then record the actor as the subject, which verify() accepts as self-access:
 * an agent got a verified receipt for a scope it was never granted, or for a record that
 * does not exist. Covered here at the SDK, the MCP tool and the CLI.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Workspace } from '../../cli/src/workspace.js';
import { buildTools, handleRequest } from '../../mcp/src/server.js';
import { createLocalDeployment, ConsentError, ScopeError, type ActionVerb } from '../src/index.js';

const PATIENT = { did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT' as const, kind: 'human' as const, seed: 'p' };
const AGENT = { did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT' as const, kind: 'agent' as const, seed: 'a' };
const DRAW = 3;
const MISSING_DRAW = 99999;
const inputsHash = 'sha256:' + 'a'.repeat(64);

async function setup() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity(PATIENT);
  const agent = dep.registerIdentity(AGENT);
  dep.putRecord({ drawId: DRAW, recordType: 'laboratory', ciphertext: 'ENC(3)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: DRAW, scope: ['Observation'], purpose: ['treatment'] });
  return { dep, nxf: dep.clientFor(agent) };
}

for (const action of ['derive', 'read', 'write', 'grant', 'revoke'] as ActionVerb[]) {
  test(`attest(${action}) without a subject is refused and logs nothing`, async () => {
    const { dep, nxf } = await setup();
    const before = (await dep.log.all()).length;
    const cases = [
      { drawId: DRAW, scope: { fhir: ['Observation'] } }, // even inside the grant
      { drawId: DRAW, scope: { fhir: ['AttendeeList'] } },
      { drawId: DRAW }, // default scope
      { drawId: MISSING_DRAW, scope: { fhir: ['Observation'] } },
    ];
    for (const { drawId, ...rest } of cases) {
      for (const subject of [{}, { subject: '' }, { subject: null as unknown as string }]) {
        await assert.rejects(
          () => nxf.attest({ action, resource: { drawId }, purpose: 'treatment', inputsHash, ...rest, ...subject }),
          (e: unknown) => e instanceof ConsentError && e.message.includes('requires the data subject'),
        );
      }
    }
    assert.equal((await dep.log.all()).length, before, 'a refused attest leaves no log entry');
  });
}

test('an agent naming itself as the subject is refused', async () => {
  const { nxf } = await setup();
  for (const drawId of [DRAW, MISSING_DRAW]) {
    await assert.rejects(
      () => nxf.attest({ action: 'derive', subject: AGENT.did, resource: { drawId }, purpose: 'treatment', scope: { fhir: ['Observation'] }, inputsHash }),
      (e: unknown) => e instanceof ConsentError && e.message.includes('no consent grant'),
    );
  }
});

test('with a subject, the grant bounds the record, purpose and scope', async () => {
  const { nxf } = await setup();
  const ok = { action: 'derive' as const, subject: PATIENT.did, resource: { drawId: DRAW }, purpose: 'treatment' as const, scope: { fhir: ['Observation'] }, inputsHash };
  await assert.rejects(() => nxf.attest({ ...ok, resource: { drawId: MISSING_DRAW } }), ConsentError);
  await assert.rejects(() => nxf.attest({ ...ok, purpose: 'operations' }), ConsentError);
  await assert.rejects(() => nxf.attest({ ...ok, scope: { fhir: ['AttendeeList'] } }), ScopeError);
  await assert.rejects(
    () => nxf.attest({ ...ok, scope: undefined as never }),
    (e: unknown) => e instanceof ScopeError && e.message.includes('explicit scope'),
  );

  const att = await nxf.attest(ok);
  assert.equal(att.subject, PATIENT.did);
  assert.equal((await nxf.selfVerify(att)).ok, true);
});

async function workspace(): Promise<string> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nxf-attest-'));
  const ws = new Workspace(dir);
  ws.addIdentity(PATIENT);
  ws.addIdentity(AGENT);
  ws.addRecord({ drawId: DRAW, recordType: 'laboratory', ciphertext: 'ENC(3)' });
  const { dep, byDid } = await ws.hydrate();
  ws.addGrant(await dep.issueGrant({ patient: byDid.get(PATIENT.did)!, grantee: AGENT.did, drawId: DRAW, scope: ['Observation'], purpose: ['treatment'] }));
  ws.setConfig({ identity: AGENT.did });
  return dir;
}

test('MCP attest_action requires the subject and saves no receipt without it', async () => {
  const dir = await workspace();
  try {
    const tools = buildTools(() => new Workspace(dir));
    const schema = tools.find((t) => t.name === 'nexifuse.attest_action')!.inputSchema;
    assert.ok(schema.required.includes('subject'));
    assert.ok(schema.required.includes('scope'));

    // The server does not validate arguments against the schema, so the call itself must refuse.
    const call = async (args: object) =>
      (await handleRequest({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'nexifuse.attest_action', arguments: args } }, tools)).result;
    const args = { action: 'derive', drawId: DRAW, purpose: 'treatment', scope: ['Observation'], inputsHash };
    for (const bad of [args, { ...args, scope: ['AttendeeList'] }, { ...args, drawId: MISSING_DRAW }, { ...args, subject: '' }]) {
      const r = await call(bad);
      assert.equal(r.isError, true);
      assert.match(r.content[0].text, /^DENIED: attest requires the data subject/);
    }
    assert.equal(new Workspace(dir).listAttestations().length, 0);

    const noScope = await call({ action: 'derive', subject: PATIENT.did, drawId: DRAW, purpose: 'treatment', inputsHash });
    assert.equal(noScope.isError, true);
    assert.match(noScope.content[0].text, /^DENIED: attest requires an explicit scope/);

    const good = await call({ ...args, subject: PATIENT.did });
    assert.equal(good.isError, undefined, good.content[0].text);
    assert.equal(JSON.parse(good.content[0].text).subject, PATIENT.did);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('nxf attest action requires --subject', async () => {
  const dir = await workspace();
  try {
    const inputs = path.join(dir, 'inputs.txt');
    fs.writeFileSync(inputs, 'inputs');
    const cli = fileURLToPath(new URL('../../cli/src/nxf.ts', import.meta.url));
    const run = (...extra: string[]) =>
      spawnSync(process.execPath, ['--import', 'tsx', cli, 'attest', 'action', '--draw', String(DRAW), '--inputs-file', inputs, ...extra], {
        encoding: 'utf8',
        // The CLI is not part of the coverage gate, so keep this child process out of it.
        env: { ...process.env, NEXIFUSE_HOME: dir, NODE_V8_COVERAGE: undefined },
      });
    const refused = run();
    assert.notEqual(refused.status, 0);
    assert.match(refused.stderr + refused.stdout, /--subject required/);
    const help = spawnSync(process.execPath, ['--import', 'tsx', cli, 'help'], {
      encoding: 'utf8',
      env: { ...process.env, NEXIFUSE_HOME: dir, NODE_V8_COVERAGE: undefined },
    });
    assert.match(help.stdout, /attest\s+action --subject <did>/);
    assert.doesNotMatch(help.stdout, /\[--subject <did>\]/);
    assert.equal(new Workspace(dir).listAttestations().length, 0);

    const ok = run('--subject', PATIENT.did);
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(new Workspace(dir).listAttestations()[0]?.subject, PATIENT.did);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
