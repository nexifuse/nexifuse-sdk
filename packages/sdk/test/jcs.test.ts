/**
 * canonicalize() against RFC 8785. Every signature, log entry-hash and verifier agreement
 * rests on canonical bytes, so this replays the RFC's reference test data, its Appendix B
 * number table, and 2999 seeded number samples (the same files conformance/run.py checks
 * the Python verifier against).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalize } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const load = (f: string) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', f), 'utf8'));
const rfc = load('jcs-rfc8785.json');
const double = (hex: string) => Buffer.from(hex, 'hex').readDoubleBE(0);

for (const c of rfc.cases as { name: string; input: string; canonical: string }[]) {
  test(`RFC 8785 reference data: ${c.name}`, () => {
    assert.equal(canonicalize(JSON.parse(c.input)), c.canonical);
  });
}

test('RFC 8785 Appendix B: every number serializes as the table says, NaN and Infinity are refused', () => {
  for (const n of rfc.numbers as { ieee754: string; canonical?: string; error?: boolean }[]) {
    if (n.error) assert.throws(() => canonicalize(double(n.ieee754)), /non-finite/, n.ieee754);
    else assert.equal(canonicalize(double(n.ieee754)), n.canonical, n.ieee754);
  }
});

test('2999 seeded number samples serialize exactly as recorded', () => {
  const { samples } = load('jcs-number-samples.json') as { samples: [string, string][] };
  assert.ok(samples.length > 2900);
  for (const [hex, want] of samples) assert.equal(canonicalize(double(hex)), want, hex);
});
