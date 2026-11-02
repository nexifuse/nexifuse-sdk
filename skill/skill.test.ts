/**
 * The skill is an operating contract handed to an agent, and it names MCP tools by
 * exact id. If a tool is renamed in the server and the skill is not updated, the
 * agent silently loses a control — "check consent first" cannot be followed with a
 * tool that does not exist. These tests pin the skill to the server it documents.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const skill = fs.readFileSync(path.join(root, 'skill/nexifuse-compliance/SKILL.md'), 'utf8');
const serverSrc = fs.readFileSync(path.join(root, 'packages/mcp/src/server.ts'), 'utf8');

/** Tool ids the MCP server actually registers. */
const served = new Set([...serverSrc.matchAll(/name:\s*'(nexifuse\.[a-z_]+)'/g)].map((m) => m[1]!));
/** Tool ids the skill instructs the agent to call. */
const referenced = new Set([...skill.matchAll(/nexifuse\.([a-z_]+)/g)].map((m) => `nexifuse.${m[1]!}`));

test('the MCP server registers the tools we expect', () => {
  assert.deepEqual(
    [...served].sort(),
    ['nexifuse.attest_action', 'nexifuse.check_consent', 'nexifuse.request_access', 'nexifuse.verify'],
  );
});

test('every tool the skill names is actually served', () => {
  const missing = [...referenced].filter((t) => !served.has(t));
  assert.deepEqual(missing, [], `SKILL.md references tools the MCP server does not expose: ${missing.join(', ')}`);
});

test('every served tool is documented in the skill', () => {
  const undocumented = [...served].filter((t) => !referenced.has(t));
  assert.deepEqual(undocumented, [], `MCP tools absent from SKILL.md: ${undocumented.join(', ')}`);
});

test('every parameter that carries approval evidence is documented in the skill', () => {
  // Rule 5 only works if the agent knows the parameter name the server checks.
  const params = new Set([...serverSrc.matchAll(/^\s+(signed[A-Za-z]+):\s*\{/gm)].map((m) => m[1]!));
  assert.ok(params.size > 0, 'the server should accept signed approval evidence');
  for (const p of params) assert.ok(skill.includes(p), `SKILL.md does not mention ${p}`);
});

test('the skill steers derived-action commitments toward the keyed form the server accepts', () => {
  assert.match(serverSrc, /\(kc\|sha256\)/);
  assert.match(skill, /`kc:<64 hex>`/);
});

test('the skill carries valid frontmatter with a name and description', () => {
  const m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(skill);
  assert.ok(m, 'SKILL.md must open with a YAML frontmatter block');
  const fm = m[1]!;
  assert.match(fm, /^name:\s*nexifuse-compliance$/m);
  assert.match(fm, /^description:/m);
});

test('the frontmatter name matches the directory it lives in', () => {
  const name = /^name:\s*(\S+)$/m.exec(skill)?.[1];
  assert.ok(fs.existsSync(path.join(root, 'skill', name!)), `skill/${name} must exist`);
});

test('the non-negotiable contract is present and ordered', () => {
  // These are the safety rules the agent is held to; losing one silently is the risk.
  const required = [
    /Check consent first/i,
    /Access only through .?request_access/i,
    /Minimum necessary/i,
  ];
  let last = -1;
  for (const re of required) {
    const at = skill.search(re);
    assert.ok(at >= 0, `SKILL.md must state: ${re}`);
    assert.ok(at > last, `contract rules must stay in order (${re} is out of place)`);
    last = at;
  }
});

test('the skill never tells the agent it will receive raw PHI', () => {
  // Zero-PHI-egress is the product claim; the skill must not contradict it.
  assert.match(skill, /never be handed raw PHI|content stays on the Hub|stays local/i);
});
