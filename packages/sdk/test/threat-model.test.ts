/**
 * security/threat-model.json is checked, not just read: every threat must name mitigating
 * code and evidence that still exist. Renaming a function, deleting a test or dropping a
 * golden vector that a threat relies on fails here, so the model cannot drift from the code.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..', '..', '..');
const model = JSON.parse(fs.readFileSync(path.join(ROOT, 'security', 'threat-model.json'), 'utf8')) as {
  schema: string;
  assets: { id: string }[];
  actors: { id: string }[];
  threats: {
    id: string;
    title: string;
    stride: string[];
    asset: string;
    actor: string;
    status: string;
    mitigations: { summary: string; code: { file: string; symbol: string }[] }[];
    tests: { file: string; name: string }[];
    residual: string;
  }[];
};

const STRIDE = new Set(['Spoofing', 'Tampering', 'Repudiation', 'Information disclosure', 'Denial of service', 'Elevation of privilege']);
const STATUS = new Set(['mitigated', 'partial', 'open', 'accepted']);
const read = (file: string) => {
  const p = path.join(ROOT, file);
  assert.ok(fs.existsSync(p), `referenced file is missing: ${file}`);
  return fs.readFileSync(p, 'utf8');
};

test('the threat model is well formed', () => {
  assert.equal(model.schema, 'nexifuse.threat-model/v1');
  const assets = new Set(model.assets.map((a) => a.id));
  const actors = new Set(model.actors.map((a) => a.id));
  const ids = model.threats.map((t) => t.id);
  assert.equal(new Set(ids).size, ids.length, 'duplicate threat id');
  for (const t of model.threats) {
    assert.match(t.id, /^T-\d{2}$/);
    assert.ok(t.title.length > 10, `${t.id}: title`);
    assert.ok(t.stride.length > 0 && t.stride.every((s) => STRIDE.has(s)), `${t.id}: stride ${t.stride.join(',')}`);
    assert.ok(assets.has(t.asset), `${t.id}: unknown asset ${t.asset}`);
    assert.ok(actors.has(t.actor), `${t.id}: unknown actor ${t.actor}`);
    assert.ok(STATUS.has(t.status), `${t.id}: status ${t.status}`);
    assert.ok(t.mitigations.length > 0 && t.mitigations.every((m) => m.summary && m.code.length > 0), `${t.id}: mitigations`);
    assert.ok(t.tests.length > 0, `${t.id}: every threat needs evidence`);
    if (t.status !== 'mitigated') assert.ok(t.residual.length > 20, `${t.id}: a ${t.status} threat must state its residual risk`);
  }
});

test('every mitigation points at code that still exists', () => {
  for (const t of model.threats) {
    for (const ref of t.mitigations.flatMap((m) => m.code)) {
      assert.ok(read(ref.file).includes(ref.symbol), `${t.id}: "${ref.symbol}" not found in ${ref.file}`);
    }
  }
});

test('every piece of evidence (test or golden vector) still exists', () => {
  for (const t of model.threats) {
    for (const ev of t.tests) {
      assert.ok(read(ev.file).includes(ev.name), `${t.id}: "${ev.name}" not found in ${ev.file}`);
    }
  }
});

test('every asset is covered by at least one threat', () => {
  const covered = new Set(model.threats.map((t) => t.asset));
  for (const a of model.assets) assert.ok(covered.has(a.id), `asset ${a.id} has no threat`);
});
