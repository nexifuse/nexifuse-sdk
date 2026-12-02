/**
 * The web front door is the fifth adapter over the one engine, and its doctrine is
 * that it adds NO verification logic of its own. These tests hold it to that: the
 * verdict it serves must equal the verdict verify() gives for the same input, the
 * golden vectors must round-trip through HTTP with their expected outcomes, and
 * malformed input must fail closed rather than 500.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AddressInfo } from 'node:net';
import { createVerifyServer } from './server.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(here, '..', '..', 'vectors', 'conformance.json'), 'utf8'));

const server = createVerifyServer();
await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => { r(); }));
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
after(() => { server.close(); });

const post = async (p: string, body: unknown, raw?: string) => {
  const res = await fetch(base + p, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: raw ?? JSON.stringify(body),
  });
  return { status: res.status, json: (await res.json()) as any };
};

test('GET / serves the dashboard', async () => {
  const res = await fetch(base + '/');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') ?? '', /text\/html/);
  assert.ok((await res.text()).length > 0);
});

test('the /verify path prefix is stripped (reverse-proxy mount)', async () => {
  const res = await fetch(base + '/verify/api/demos');
  assert.equal(res.status, 200);
  assert.ok(Array.isArray((await res.json() as any).cases));
});

test('GET /api/demos exposes every golden case with its expectation', async () => {
  const res = await fetch(base + '/api/demos');
  assert.equal(res.status, 200);
  const body = (await res.json()) as any;
  assert.equal(body.cases.length, vectors.cases.length);
  assert.ok(body.didDocs.length > 0, 'the demo DID registry must ship with the cases');
  for (const c of body.cases) {
    assert.ok(typeof c.name === 'string' && c.name.length > 0);
    assert.ok(c.expect, `case ${c.name} must carry its expected verdict`);
  }
});

test('unknown routes 404 as JSON', async () => {
  const res = await fetch(base + '/api/nope');
  assert.equal(res.status, 404);
  assert.ok((await res.json() as any).error);
});

test('invalid JSON is a 400, not a 500', async () => {
  const r = await post('/api/verify', null, '{ not json');
  assert.equal(r.status, 400);
  assert.match(r.json.error, /valid JSON/);
});

test('a non-object attestation is a 400', async () => {
  for (const body of [{ attestation: 'x' }, { attestation: 7 }, { attestation: true }]) {
    const r = await post('/api/verify', body);
    assert.equal(r.status, 400, `${JSON.stringify(body)} must be refused`);
  }
});

test('every malformed body fails closed — 400, or a deny verdict, never a permit', async () => {
  // `attestation: null` falls through the "bare attestation" convenience path and the
  // wrapper itself is verified; that is fine precisely because it denies on shape.
  for (const body of [{ attestation: null }, {}, { attestation: {} }, { attestation: [] }]) {
    const r = await post('/api/verify', body);
    if (r.status === 200) {
      assert.equal(r.json.verdict.ok, false, `${JSON.stringify(body)} must not permit`);
    } else {
      assert.equal(r.status, 400);
    }
  }
});

test('garbage shaped like an attestation fails closed, it does not crash', async () => {
  const r = await post('/api/verify', { attestation: { schema: 'wrong', id: 'x' } });
  assert.equal(r.status, 200);
  assert.equal(r.json.verdict.ok, false);
  assert.equal(r.json.verdict.decision, 'deny');
});

// The core claim: HTTP must not change the verdict. Every committed vector, over the wire.
for (const c of vectors.cases as any[]) {
  test(`vector over HTTP: ${c.name} -> ${c.expect.ok ? 'permit' : 'deny'}`, async () => {
    const r = await post('/api/verify', {
      attestation: c.attestation,
      grant: c.grant ?? undefined,
      logSegment: c.logSegment ?? undefined,
      didDocs: vectors.didDocs,
      ctx: { ...(c.ctx ?? {}), now: vectors.now },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.verdict.ok, c.expect.ok, `${c.name}: ${r.json.verdict.reasons?.join('; ')}`);
    for (const name of c.expect.failing ?? []) {
      const chk = r.json.verdict.checks.find((x: any) => x.name === name);
      assert.equal(chk?.ok, false, `${c.name}: check "${name}" should have failed`);
    }
  });
}

test('a bare attestation body (no wrapper) is accepted', async () => {
  const valid = (vectors.cases as any[]).find((c) => c.expect.ok);
  const r = await post('/api/verify', valid.attestation);
  assert.equal(r.status, 200);
  assert.ok(r.json.verdict, 'a bare attestation must still produce a verdict');
});

test('the Python cross-check runs and agrees with the TS engine', async () => {
  const valid = (vectors.cases as any[]).find((c) => c.expect.ok);
  const r = await post('/api/verify', {
    attestation: valid.attestation,
    grant: valid.grant ?? undefined,
    logSegment: valid.logSegment ?? undefined,
    didDocs: vectors.didDocs,
    ctx: { ...(valid.ctx ?? {}), now: vectors.now },
  });
  assert.equal(r.json.crosscheck.engine, 'python-reference');
  // If python3 or cryptography is unavailable the field reports an error rather than
  // silently claiming agreement — that is the contract we assert here.
  if (r.json.crosscheck.error) {
    assert.equal(r.json.crosscheck.agrees, null, 'an unavailable verifier must not claim agreement');
  } else {
    assert.equal(r.json.crosscheck.agrees, true, 'two engines must agree on a golden vector');
    assert.equal(r.json.crosscheck.ok, r.json.verdict.ok);
  }
});

test('the cross-check never blocks the primary verdict', async () => {
  const valid = (vectors.cases as any[]).find((c) => c.expect.ok);
  const r = await post('/api/verify', { attestation: valid.attestation, didDocs: vectors.didDocs, ctx: { now: vectors.now } });
  assert.ok(r.json.verdict, 'a verdict is always returned regardless of cross-check outcome');
});

test('reviewers named by the request: both engines use them, and the verdict is not authoritative', async () => {
  const c = (vectors.cases as any[]).find((x) => x.name === 'breakglass-reviewed-valid');
  const body = (ctx: any) => ({
    attestation: c.attestation, logSegment: c.logSegment, didDocs: vectors.didDocs, ctx: { ...ctx, now: vectors.now },
  });
  const named = await post('/api/verify', body(c.ctx));
  assert.equal(named.json.verdict.ok, true, named.json.verdict.reasons?.join('; '));
  assert.equal(named.json.trust.authoritative, false);
  assert.ok(named.json.trust.reasons.some((r: string) => r.includes('named the reviewers')));
  if (!named.json.crosscheck.error) assert.equal(named.json.crosscheck.agrees, true);

  const none = await post('/api/verify', body({}));
  assert.equal(none.json.verdict.ok, false, 'without a reviewer list no approval counts');
  if (!none.json.crosscheck.error) assert.equal(none.json.crosscheck.agrees, true);

  const nullList = await post('/api/verify', body({ authorizedReviewers: null }));
  assert.equal(nullList.json.verdict.ok, false, 'null reviewer list behaves like omitted');
  if (!nullList.json.crosscheck.error) assert.equal(nullList.json.crosscheck.agrees, true);

  const bad = await post('/api/verify', body({ authorizedReviewers: 'everyone' }));
  assert.equal(bad.status, 400);
});
