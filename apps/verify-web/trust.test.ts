/**
 * Threat model T-24: a permit from the web verifier must not pass as proof when the caller
 * supplied the keys. Keys come from a trusted registry; a request may add documents for
 * DIDs the registry does not know, never replace one it does; and every response says
 * whether its verdict rests on the registry alone.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AddressInfo } from 'node:net';
import {
  issue, generateEd25519Signer, InMemoryDidResolver, MemoryLogStore, type DidDocument,
} from '../../packages/sdk/src/index.js';
import { createVerifyServer, configFromEnv, loadDidDocs, type VerifyServerConfig } from './server.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(here, '..', '..', 'vectors', 'conformance.json'), 'utf8'));
const validAccess = vectors.cases.find((c: { name: string }) => c.name === 'valid-access');
const AGENT = validAccess.attestation.actor.did as string;

const servers: import('node:http').Server[] = [];
after(() => { for (const s of servers) s.close(); });

async function start(config: VerifyServerConfig = {}) {
  const server = createVerifyServer(config);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => { r(); }));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return async (body: unknown) => {
    const res = await fetch(`${base}/api/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: res.status, json: (await res.json()) as any };
  };
}

const demo = await start();
// A real deployment: the registry is configured, and the clock sits at the vectors' time.
const configured = await start({ trustedDidDocs: vectors.didDocs, clock: () => new Date(vectors.now) });

const validBody = { attestation: validAccess.attestation, grant: validAccess.grant, logSegment: validAccess.logSegment };

/** A self-access receipt by a DID nobody registered, signed with the forger's own key. */
async function forgedSelfAccess() {
  const did = 'did:nxid:d3b0f79e-32d0-5391-ac3d-29bc6a082c1d';
  const { signer, publicKey } = generateEd25519Signer(`${did}#key-1`);
  const resolver = new InMemoryDidResolver();
  resolver.registerKey(did, signer.kid, publicKey, 'EdDSA');
  const attestation = await issue({
    type: 'access',
    actor: { did, kind: 'human', role: 'PATIENT' },
    subject: did,
    resource: { drawId: 9, fhir: ['Observation'] },
    action: 'read',
    purpose: 'patient-access',
    consent: { method: 'patient-key', grantRef: `draw:9#${did}`, verifiedAt: vectors.now },
    scope: { fhir: ['Observation'], minimumNecessary: true },
    policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
    time: { issuedAt: vectors.now },
    signer,
    log: new MemoryLogStore('mallory'),
  });
  return { did, kid: signer.kid, attestation, didDocs: resolver.snapshot() };
}

test('the demo registry never yields an authoritative verdict', async () => {
  const r = await demo(validBody);
  assert.equal(r.json.verdict.ok, true);
  assert.equal(r.json.trust.authoritative, false);
  assert.equal(r.json.trust.registry, 'demo');
  assert.match(r.json.trust.reasons.join('\n'), /published test seeds/);
  assert.ok(r.json.trust.keys.length > 0 && r.json.trust.keys.every((k: any) => k.source === 'registry'));
});

test('a configured registry and the default policy give an authoritative verdict', async () => {
  const r = await configured(validBody);
  assert.equal(r.json.verdict.ok, true, r.json.verdict.reasons?.join('; '));
  assert.deepEqual(r.json.trust.reasons, []);
  assert.equal(r.json.trust.authoritative, true);
  assert.equal(r.json.trust.registry, 'configured');
  assert.ok(r.json.trust.keys.some((k: any) => k.id.startsWith(`${AGENT}#`) && k.source === 'registry'), 'the actor key is reported');
});

test('a forged receipt over keys the caller supplied still verifies, but is labelled as such', async () => {
  const f = await forgedSelfAccess();
  const r = await configured({ attestation: f.attestation, didDocs: f.didDocs });
  assert.equal(r.json.verdict.ok, true, 'consistent with the supplied key, so verify() permits');
  assert.equal(r.json.trust.authoritative, false);
  assert.deepEqual(r.json.trust.keys, [{ id: f.kid, source: 'request' }]);
  assert.match(r.json.trust.reasons.join('\n'), new RegExp(`${f.kid} came from the request`));
  assert.equal(r.json.crosscheck.agrees ?? true, true, 'the Python verifier sees the same documents');
});

test("a different document for a registered DID is refused: nobody can swap in a key for a real actor", async () => {
  const { publicKey } = generateEd25519Signer(`${AGENT}#key-1`);
  const swapped = InMemoryDidResolver.fromSnapshot([]);
  swapped.registerKey(AGENT, `${AGENT}#key-1`, publicKey, 'EdDSA');
  for (const send of [demo, configured]) {
    const r = await send({ ...validBody, didDocs: swapped.snapshot() });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /is in the trusted registry; a different document for it is refused/);
  }
});

test('sending the registry its own documents is allowed', async () => {
  const r = await configured({ ...validBody, didDocs: vectors.didDocs });
  assert.equal(r.status, 200);
  assert.equal(r.json.trust.authoritative, true);
});

test('a document cannot speak for another DID, by fragment or by key id', async () => {
  const f = await forgedSelfAccess();
  const pem = f.didDocs[0]!.verificationMethod[0]!.publicKeyPem;
  const vm = (id: string, controller: string) => ({ id, controller, publicKeyPem: pem, alg: 'EdDSA' });
  const bad: [string, unknown][] = [
    ['fragment in the id', [{ id: `${AGENT}#evil`, verificationMethod: [vm(`${AGENT}#evil#k`, `${AGENT}#evil`)] }]],
    ['key filed under a registered DID', [{ id: f.did, verificationMethod: [vm(`${AGENT}#key-1`, f.did)] }]],
    ['controller is another DID', [{ id: f.did, verificationMethod: [vm(`${f.did}#k`, AGENT)] }]],
  ];
  for (const [why, didDocs] of bad) {
    const r = await configured({ ...validBody, didDocs });
    assert.equal(r.status, 400, why);
  }
});

test('malformed DID documents are a 400, not a 500', async () => {
  const pemless = { id: 'did:nxid:b516e17a-c683-53e1-87a0-6f5adb2e44a9', verificationMethod: [{ id: 'did:nxid:b516e17a-c683-53e1-87a0-6f5adb2e44a9#k', controller: 'did:nxid:b516e17a-c683-53e1-87a0-6f5adb2e44a9', alg: 'EdDSA' }] };
  const badPem = { id: 'did:nxid:b516e17a-c683-53e1-87a0-6f5adb2e44a9', verificationMethod: [{ ...pemless.verificationMethod[0], publicKeyPem: 'not a key' }] };
  const cases: unknown[] = [
    {}, 'did:x', [null], [{ id: 'not-a-did', verificationMethod: [] }], [{ id: 'did:nxid:b516e17a-c683-53e1-87a0-6f5adb2e44a9' }],
    [{ id: 'did:nxid:b516e17a-c683-53e1-87a0-6f5adb2e44a9', verificationMethod: [] }], [pemless], [badPem], [badPem, badPem],
  ];
  for (const didDocs of cases) {
    const r = await configured({ ...validBody, didDocs });
    assert.equal(r.status, 400, JSON.stringify(didDocs));
    assert.ok(r.json.error);
  }
  const notObject = await configured(null);
  assert.equal(notObject.status, 400);
});

test('settings the request relaxes are named, and make the verdict non-authoritative', async () => {
  const r = await configured({ ...validBody, ctx: { now: vectors.now, allowUnsignedGrants: true, clockSkewSeconds: 3600 } });
  assert.equal(r.json.trust.authoritative, false);
  const why = r.json.trust.reasons.join('\n');
  assert.equal(r.json.trust.reasons.length, 2, why);
  assert.match(why, /unsigned consent grants/);
  assert.match(why, /clock skew to 3600s/);
  // Tightening is not a relaxation, and the evaluation time only moves the optional
  // currently-active check, so neither touches authority.
  for (const ctx of [{ clockSkewSeconds: 5 }, { now: '2099-01-01T00:00:00Z' }]) {
    const r2 = await configured({ ...validBody, ctx });
    assert.equal(r2.json.trust.authoritative, true, JSON.stringify(ctx));
  }
});

test('a configured registry checks currently-active against the server clock by default', async () => {
  const active = async (r: { json: any }) => r.json.verdict.checks.find((c: any) => c.name === 'currently-active').ok;
  const late = await start({ trustedDidDocs: vectors.didDocs, clock: () => new Date('2099-01-01T00:00:00Z') });
  const r = await late(validBody);
  assert.equal(await active(r), false, 'long expired by the server clock');
  assert.equal(r.json.verdict.ok, true, 'and still a valid historical fact');
  assert.equal(await active(await configured(validBody)), true);
});

test('the registry file and limits come from the environment', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nxf-registry-'));
  try {
    const asArray = path.join(dir, 'a.json');
    const asObject = path.join(dir, 'b.json');
    const empty = path.join(dir, 'c.json');
    fs.writeFileSync(asArray, JSON.stringify(vectors.didDocs));
    fs.writeFileSync(asObject, JSON.stringify({ didDocs: vectors.didDocs }));
    fs.writeFileSync(empty, '[]');
    assert.deepEqual(loadDidDocs(asArray).map((d: DidDocument) => d.id), vectors.didDocs.map((d: DidDocument) => d.id));
    assert.equal(loadDidDocs(asObject).length, vectors.didDocs.length);
    assert.throws(() => loadDidDocs(empty), /registry is empty/);

    const cfg = configFromEnv({ NEXIFUSE_TRUSTED_DID_DOCS: asArray, VERIFY_RATE_LIMIT: '5', TRUST_PROXY_HOPS: '1' });
    assert.equal(cfg.trustedDidDocs?.length, vectors.didDocs.length);
    assert.deepEqual(cfg.rateLimit, { limit: 5, windowMs: 60_000 });
    assert.equal(cfg.trustProxyHops, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const defaults = configFromEnv({});
  assert.equal(defaults.trustedDidDocs, undefined, 'unset means the demo registry');
  assert.deepEqual(defaults.rateLimit, { limit: 60, windowMs: 60_000 });
  assert.equal(defaults.trustProxyHops, 0);
  assert.equal(configFromEnv({ VERIFY_RATE_LIMIT: '0' }).rateLimit, false);
  for (const env of [{ VERIFY_RATE_LIMIT: '-1' }, { VERIFY_RATE_LIMIT: 'lots' }, { TRUST_PROXY_HOPS: '1.5' }]) {
    assert.throws(() => configFromEnv(env), /must be a whole number/);
  }
});
