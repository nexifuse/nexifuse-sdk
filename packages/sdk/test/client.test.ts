/**
 * The NexiFuse client is the surface most integrators actually touch, and it is where
 * the fail-closed promise is either kept or quietly dropped: it decides what to refuse
 * BEFORE anything is fetched from the Hub. These tests drive the refusal paths and the
 * configuration branches (custom clock, TTL, policy doc, transport, file-backed log)
 * that the happy-path suites never reach.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  NexiFuse,
  createLocalDeployment,
  verify,
  ConsentError,
  PolicyError,
  ScopeError,
  DEFAULT_POLICY,
  type Policy,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

async function setup(opts?: Parameters<typeof createLocalDeployment>[0]) {
  const dep = createLocalDeployment(opts);
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  dep.putRecord({ drawId: 1, recordType: 'laboratory', ciphertext: 'ENC(1)' });
  const grant = await dep.issueGrant({
    patient, grantee: agent.did, drawId: 1, scope: ['Observation'], purpose: ['treatment'],
  });
  return { dep, patient, agent, grant, nxf: dep.clientFor(agent, { clock }) };
}

// --- checkConsent: the pre-flight gate -------------------------------------------

test('checkConsent allows a request inside the grant', async () => {
  const s = await setup();
  const c = await s.nxf.checkConsent({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment', scope: ['Observation'] });
  assert.equal(c.allowed, true, c.reasons.join('; '));
  assert.equal(c.grantRef, s.grant.grantRef);
});

test('checkConsent denies when no grant exists at all', async () => {
  const s = await setup();
  const c = await s.nxf.checkConsent({ subject: s.patient.did, resource: { drawId: 999 }, purpose: 'treatment' });
  assert.equal(c.allowed, false);
  assert.match(c.reasons.join(' '), /no grant/);
  assert.equal(c.grantRef, undefined, 'no grant means no grantRef to report');
});

test('checkConsent denies an unauthorized purpose', async () => {
  const s = await setup();
  const c = await s.nxf.checkConsent({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'research' });
  assert.equal(c.allowed, false);
  assert.match(c.reasons.join(' '), /purpose research not authorized/);
});

test('checkConsent denies scope beyond the grant, and names both sides', async () => {
  const s = await setup();
  const c = await s.nxf.checkConsent({
    subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment',
    scope: ['Observation', 'Condition'],
  });
  assert.equal(c.allowed, false);
  const why = c.reasons.join(' ');
  assert.match(why, /Condition/);
  assert.match(why, /exceeds grant/);
});

test('checkConsent denies once the grant is revoked', async () => {
  const s = await setup();
  await s.dep.grants.revoke(s.grant.grantRef, '2026-05-01T00:00:00Z', 'withdrawn');
  const c = await s.nxf.checkConsent({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment' });
  assert.equal(c.allowed, false);
  assert.match(c.reasons.join(' '), /grant invalid/);
});

test('checkConsent reports every reason, not just the first', async () => {
  const s = await setup();
  await s.dep.grants.revoke(s.grant.grantRef, '2026-05-01T00:00:00Z', 'withdrawn');
  const c = await s.nxf.checkConsent({
    subject: s.patient.did, resource: { drawId: 1 }, purpose: 'research', scope: ['Condition'],
  });
  assert.equal(c.allowed, false);
  assert.ok(c.reasons.length >= 3, `expected several reasons, got ${c.reasons.length}: ${c.reasons.join('; ')}`);
});

// --- access(): fail closed BEFORE the Hub is touched ------------------------------

test('access requires an explicit scope - deny-all is the default', async () => {
  const s = await setup();
  for (const scope of [undefined, { fhir: [] }] as any[]) {
    await assert.rejects(
      () => s.nxf.access({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment', scope }),
      ScopeError,
      `scope ${JSON.stringify(scope)} must be refused`,
    );
  }
});

test('access with no grant throws ConsentError and fetches nothing', async () => {
  const s = await setup();
  // Spy on the deployment's record source: a denied request must short-circuit
  // before anything is fetched, so a leak cannot happen even on the error path.
  let fetched = 0;
  const src = s.dep.recordSource as unknown as { fetch: (ref: unknown) => unknown };
  const real = src.fetch.bind(src);
  src.fetch = (ref: unknown) => { fetched++; return real(ref); };

  await assert.rejects(
    () => s.nxf.access({ subject: s.patient.did, resource: { drawId: 4242 }, purpose: 'treatment', scope: { fhir: ['Observation'] } }),
    ConsentError,
  );
  assert.equal(fetched, 0, 'a denied request must never reach the record source');
});

test('access beyond the granted scope throws ScopeError', async () => {
  const s = await setup();
  await assert.rejects(
    () => s.nxf.access({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment', scope: { fhir: ['Observation', 'Condition'] } }),
    ScopeError,
  );
});

test('access with an unauthorized purpose throws ConsentError', async () => {
  const s = await setup();
  await assert.rejects(
    () => s.nxf.access({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'research', scope: { fhir: ['Observation'] } }),
    ConsentError,
  );
});

test('a deny-by-default policy refuses even a fully consented access', async () => {
  const denyAll: Policy = { ...DEFAULT_POLICY, id: 'pol.denyall', version: '1', default: 'deny', rules: [] };
  const s = await setup({ policyDoc: denyAll });
  await assert.rejects(
    () => s.nxf.access({ subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment', scope: { fhir: ['Observation'] } }),
    PolicyError,
  );
});

// --- configuration branches -------------------------------------------------------

test('the default clock is used when none is injected', async () => {
  const s = await setup();
  const plain = s.dep.clientFor(s.agent); // no clock
  const { attestation } = await plain.access({
    subject: s.patient.did, resource: { drawId: 1, fhir: ['Observation'] },
    purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  const drift = Math.abs(Date.parse(attestation.time.issuedAt) - Date.now());
  assert.ok(drift < 60_000, `issuedAt should track real time, drifted ${drift}ms`);
});

test('defaultTtlSeconds drives the validity window', async () => {
  const s = await setup();
  // TTL is a NexiFuse-constructor option rather than a clientFor one, so wire the
  // client directly from the deployment's parts.
  const short = new NexiFuse({
    hub: 'https://hub.local',
    signer: s.agent.signer,
    actor: { did: s.agent.did, kind: s.agent.kind, role: s.agent.role },
    log: s.dep.log,
    grants: s.dep.grants,
    resolver: s.dep.resolver,
    recordSource: s.dep.recordSource,
    policies: s.dep.policies,
    policyDoc: s.dep.policyDoc,
    clock,
    defaultTtlSeconds: 30,
  });
  const { attestation } = await short.access({
    subject: s.patient.did, resource: { drawId: 1, fhir: ['Observation'] },
    purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  const span = (Date.parse(attestation.time.expiresAt) - Date.parse(attestation.time.issuedAt)) / 1000;
  assert.equal(span, 30);
});

test('no record bytes ever reach a non-Hub destination (egress guard)', async () => {
  const s = await setup();
  await s.nxf.access({
    subject: s.patient.did, resource: { drawId: 1, fhir: ['Observation'] },
    purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  // The deployment-level recorder captures every outbound call; whatever was sent to
  // a non-Hub host must not contain the ciphertext, let alone plaintext.
  const offHub = JSON.stringify(s.dep.transport.calls.filter((c) => c.kind !== 'hub'));
  assert.ok(!offHub.includes('ENC(1)'), `record bytes leaked off-Hub: ${offHub.slice(0, 200)}`);
});

test('actor is exposed for telemetry', async () => {
  const s = await setup();
  assert.equal(s.nxf.actor.did, s.agent.did);
  assert.equal(s.nxf.actor.role, 'AGENT');
});

// --- attest(): non-read actions ---------------------------------------------------

test('attest mints an action receipt that verifies', async () => {
  const s = await setup();
  const att = await s.nxf.attest({
    action: 'derive', subject: s.patient.did, resource: { drawId: 1 }, purpose: 'treatment',
    scope: { fhir: ['Observation'] }, inputsHash: `sha256:${'a'.repeat(64)}`,
  });
  assert.equal(att.action, 'derive');
  assert.equal(att.type, 'action');
  assert.equal(att.binding?.inputsHash, `sha256:${'a'.repeat(64)}`);
  const v = await s.nxf.selfVerify(att);
  assert.equal(v.ok, true, v.reasons.join('; '));
});

test('selfVerify accepts extra context and can be made strict', async () => {
  const s = await setup();
  const { attestation } = await s.nxf.access({
    subject: s.patient.did, resource: { drawId: 1, fhir: ['Observation'] },
    purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  assert.equal((await s.nxf.selfVerify(attestation)).ok, true);
  // Strict anchoring with no anchor present must fail closed even for our own receipt.
  const strict = await s.nxf.selfVerify(attestation, { requireAnchor: true });
  assert.equal(strict.ok, false);
  assert.match(strict.reasons.join(' '), /anchor/);
});

test('a receipt from the client verifies under a bare, independent verifier', async () => {
  const s = await setup();
  const { attestation } = await s.nxf.access({
    subject: s.patient.did, resource: { drawId: 1, fhir: ['Observation'] },
    purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  // No client involved: exactly what a third party would run.
  const v = await verify(attestation, {
    didResolver: s.dep.resolver,
    grants: s.dep.grants,
    policies: s.dep.policies,
    logSegment: await s.dep.log.all(),
    now: new Date(AT),
  });
  assert.equal(v.ok, true, v.reasons.join('; '));
});

// --- createLocalDeployment branches ----------------------------------------------

test('identities are deterministic from a seed and random without one', async () => {
  const a = createLocalDeployment().registerIdentity({ did: 'did:nxid:1a16720d-f213-5d9c-ad2b-18a1d1eefb13', role: 'AGENT', kind: 'agent', seed: 's' });
  const b = createLocalDeployment().registerIdentity({ did: 'did:nxid:1a16720d-f213-5d9c-ad2b-18a1d1eefb13', role: 'AGENT', kind: 'agent', seed: 's' });
  const pem = async (dep: any, kid: string) => (await dep.resolveKey?.(kid))?.export({ type: 'spki', format: 'pem' });
  assert.equal(a.kid, b.kid, 'same seed should yield the same kid');

  const r1 = createLocalDeployment();
  const r2 = createLocalDeployment();
  const k1 = await r1.resolver.resolveKey(r1.registerIdentity({ did: 'did:nxid:4d883348-ec9a-5072-8552-cf1c9119ceed', role: 'AGENT', kind: 'agent' }).kid);
  const k2 = await r2.resolver.resolveKey(r2.registerIdentity({ did: 'did:nxid:4d883348-ec9a-5072-8552-cf1c9119ceed', role: 'AGENT', kind: 'agent' }).kid);
  assert.notDeepEqual(
    k1!.export({ type: 'spki', format: 'pem' }),
    k2!.export({ type: 'spki', format: 'pem' }),
    'unseeded identities must not collide',
  );
  void pem;
});

test('a file-backed log persists across deployment instances', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nxf-log-'));
  const logFile = path.join(dir, 'log.json');
  try {
    const s = await setup({ logFile, logId: 'persisted' });
    await s.nxf.access({
      subject: s.patient.did, resource: { drawId: 1, fhir: ['Observation'] },
      purpose: 'treatment', scope: { fhir: ['Observation'] },
    });
    assert.ok(fs.existsSync(logFile), 'the log file should exist on disk');

    // A fresh deployment over the same file sees the earlier entries.
    const reopened = createLocalDeployment({ logFile, logId: 'persisted' });
    const entries = await reopened.log.all();
    assert.ok(entries.length > 0, 'entries must survive a new deployment over the same file');
    assert.equal((await reopened.log.verify()).ok, true, 'the reloaded chain must still verify');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('issueGrant honours an explicit method and issuedAt', async () => {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:b7226191-a766-525a-b26c-305f8cf6ae52', role: 'PATIENT', kind: 'human', seed: 'q' });
  const agent = dep.registerIdentity({ did: 'did:nxid:6ae19059-4ab8-5393-a8b4-b79e82d1e021', role: 'AGENT', kind: 'agent', seed: 'qa' });
  const g = await dep.issueGrant({
    patient, grantee: agent.did, drawId: 7, scope: ['Observation'], purpose: ['treatment'],
    method: 'delegated', issuedAt: '2026-01-01T00:00:00.000Z',
  });
  assert.equal(g.method, 'delegated');
  assert.equal(g.issuedAt, '2026-01-01T00:00:00.000Z');
});

test('clientFor can override the acting role and kind', async () => {
  const s = await setup();
  const asService = s.dep.clientFor(s.agent, { clock, actor: { kind: 'service', role: 'CLINICIAN' } as any });
  assert.equal(asService.actor.kind, 'service');
  assert.equal(asService.actor.role, 'CLINICIAN');
  assert.equal(asService.actor.did, s.agent.did, 'the DID is still the registered identity');
});
