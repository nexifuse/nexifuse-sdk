/**
 * public routes cannot accept caller-selected identities. The acting principal
 * is fixed by authentication; a caller-supplied identity that differs is rejected.
 * Tests the pure enforcement used by the MCP server (packages/mcp/src/identity.ts).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveActingDid, unsafeCallerIdentityAllowed } from '../../mcp/src/identity.js';

const AUTH = 'did:nxid:6cdc043f-9e71-5216-9d69-6b4799dc685b';
const OTHER = 'did:nxid:b70c96bb-63f3-5f26-952e-d85e59ea19da';

test('no requested identity -> acts as the authenticated principal', () => {
  const r = resolveActingDid(AUTH, undefined, {});
  assert.deepEqual(r, { did: AUTH, overridden: false });
});

test('requesting the SAME identity is a no-op (allowed)', () => {
  const r = resolveActingDid(AUTH, AUTH, {});
  assert.equal(r.did, AUTH);
  assert.equal(r.overridden, false);
});

test('a caller-selected DIFFERENT identity is REJECTED by default', () => {
  assert.throws(
    () => resolveActingDid(AUTH, OTHER, {}),
    /caller-selected identity is not permitted/,
  );
});

test('unauthenticated request is rejected', () => {
  assert.throws(() => resolveActingDid(undefined, undefined, {}), /no authenticated identity/);
});

test('the override is only honored behind the explicit internal/test flag', () => {
  // default (no flag): rejected
  assert.equal(unsafeCallerIdentityAllowed({}), false);
  // internal/test use: honored
  const env = { NEXIFUSE_UNSAFE_CALLER_IDENTITY: '1' };
  assert.equal(unsafeCallerIdentityAllowed(env), true);
  const r = resolveActingDid(AUTH, OTHER, env);
  assert.deepEqual(r, { did: OTHER, overridden: true });
});

test('the unsafe flag REFUSES to load in production', () => {
  assert.throws(
    () => unsafeCallerIdentityAllowed({ NEXIFUSE_UNSAFE_CALLER_IDENTITY: '1', NODE_ENV: 'production' }),
    /must not be set in production/,
  );
});
