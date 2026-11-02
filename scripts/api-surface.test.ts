/**
 * The public API snapshot (packages/sdk/api-surface.json) is current, and the semver rule
 * holds: removing or changing an export, or adding a required member to an interface, is
 * breaking and needs a major version bump; adding exports or optional members is not.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compare, currentSurface, main, undocumentedExports, type Snapshot } from './api-surface.mjs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nxf-api-'));
after(() => { fs.rmSync(dir, { recursive: true, force: true }); });

const now = currentSurface();
const write = (name: string, s: Snapshot) => {
  const p = path.join(dir, name);
  fs.writeFileSync(p, JSON.stringify(s));
  return p;
};
const edit = (f: (e: Snapshot['entries']) => void, version = now.version): Snapshot => {
  const s = structuredClone(now);
  f(s.entries);
  return { ...s, version };
};

test('the committed snapshot matches the sources', () => {
  assert.equal(main(['--check']), 0, 'run: npx tsx scripts/api-surface.mts --update');
  assert.ok(Object.keys(now.entries).length > 200);
  assert.deepEqual(now.entries.verify, { kind: 'function', shape: ['(att: Attestation, ctx: VerificationContext) => Promise<Verdict>'] });
});

test('every public export has a doc comment', () => {
  assert.deepEqual(undocumentedExports(), []);
  assert.equal(main(['--check'], undefined, ['newExport']), 1, 'one undocumented export fails the check');
});

test('union members print in a fixed order, so a reorder is not an API change', () => {
  assert.deepEqual(now.entries.ActionVerb, { kind: 'type', shape: ['"derive" | "grant" | "read" | "revoke" | "write"'] });
});

test('removals and changed signatures are breaking; additions are not', () => {
  const before = edit((e) => {
    e.gone = { kind: 'function', shape: ['(): void'] };
    delete e.canonicalize;
    e.verify = { kind: 'function', shape: ['(att: Attestation): Promise<Verdict>'] };
  });
  const c = compare(before, now);
  assert.deepEqual(c.removed, ['gone']);
  assert.deepEqual(c.added, ['canonicalize']);
  assert.deepEqual(c.breaking, ['verify']);
});

test('an optional interface member is compatible; a required one breaks implementers', () => {
  const signer = now.entries.Signer!;
  const optional = edit((e) => { e.Signer = { ...signer, shape: signer.shape.filter((l) => !l.startsWith('signBytes?')) }; });
  assert.deepEqual(compare(optional, now).compatible, ['Signer']);
  const required = edit((e) => { e.Signer = { ...signer, shape: signer.shape.filter((l) => !l.startsWith('signPayload')) }; });
  assert.deepEqual(compare(required, now).breaking, ['Signer']);
  const kind = edit((e) => { e.Signer = { kind: 'type', shape: signer.shape.filter((l) => !l.startsWith('signBytes?')) }; });
  assert.deepEqual(compare(kind, now).breaking, ['Signer'], 'a change of kind is never compatible');
});

test('--check fails on a stale, missing or other-version snapshot', () => {
  assert.equal(main(['--check'], write('stale.json', edit((e) => { delete e.verify; }))), 1);
  assert.equal(main(['--check'], path.join(dir, 'missing.json')), 1);
  assert.equal(main(['--check'], write('version.json', { ...now, version: '0.9.0' })), 1);
  assert.equal(main([]), 2, 'no mode is a usage error');
});

test('--update refuses a breaking change without a major bump', () => {
  const p = write('breaking.json', edit((e) => { e.removedLater = { kind: 'const', shape: ['1'] }; }));
  assert.equal(main(['--update'], p), 1);
  assert.ok(JSON.parse(fs.readFileSync(p, 'utf8')).entries.removedLater, 'the snapshot is left alone');
  assert.equal(main(['--update', '--allow-breaking'], p), 0, 'unless told to, deliberately');
  assert.equal(JSON.parse(fs.readFileSync(p, 'utf8')).entries.removedLater, undefined);

  const older = write('older-major.json', edit((e) => { e.removedLater = { kind: 'const', shape: ['1'] }; }, `${Number(now.version.split('.')[0]) - 1}.9.0`));
  assert.equal(main(['--update'], older), 0, 'a major bump allows it');

  const additive = write('additive.json', edit((e) => { delete e.verify; }));
  assert.equal(main(['--update'], additive), 0, 'adding an export never needs a bump');
  assert.equal(main(['--update'], path.join(dir, 'fresh.json')), 0, 'the first snapshot');
  assert.equal(main(['--check'], path.join(dir, 'fresh.json')), 0);
});
