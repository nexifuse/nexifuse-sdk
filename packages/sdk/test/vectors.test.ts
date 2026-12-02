/**
 * Conformance test (Phase 0 exit): re-verify every golden vector and assert the
 * verdict matches the frozen expectation. Any third-party verify() must pass this.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verify, InMemoryDidResolver, type VerificationContext } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(__dirname, '..', '..', '..', 'vectors', 'conformance.json');
const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));

test('conformance bundle exists and is non-trivial', () => {
  assert.equal(bundle.schema, 'nexifuse.conformance/v1');
  assert.ok(Array.isArray(bundle.cases) && bundle.cases.length >= 16, 'expected ≥16 cases');
});

for (const c of bundle.cases as any[]) {
  test(`vector: ${c.name}`, async () => {
    const resolver = InMemoryDidResolver.fromSnapshot(bundle.didDocs);
    const ctx: VerificationContext = {
      didResolver: resolver,
      grant: c.grant,
      logSegment: c.logSegment,
      now: new Date(c.ctx?.now ?? bundle.now),
      allowUnsignedGrants: c.ctx?.allowUnsignedGrants ?? false,
      requireAnchor: c.ctx?.requireAnchor ?? false,
      clockSkewSeconds: c.ctx?.clockSkewSeconds ?? 60,
      ...(c.ctx?.authorizedReviewers ? { authorizedReviewers: new Set<string>(c.ctx.authorizedReviewers) } : {}),
    };
    const verdict = await verify(c.attestation, ctx);
    assert.equal(
      verdict.ok,
      c.expect.ok,
      `${c.name}: expected ok=${c.expect.ok}, got ${verdict.ok}. reasons: ${verdict.reasons.join(' | ')}`,
    );
    for (const name of c.expect.failing ?? []) {
      const chk = verdict.checks.find((x) => x.name === name);
      assert.ok(chk, `${c.name}: expected a check named "${name}"`);
      assert.equal(chk.severity, 'required', `${c.name}: check "${name}" should be required`);
      assert.equal(chk.ok, false, `${c.name}: expected required check "${name}" to FAIL`);
    }
  });
}
