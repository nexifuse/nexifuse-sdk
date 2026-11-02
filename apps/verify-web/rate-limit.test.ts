/**
 * Threat model T-25: the open verify route must not be floodable. Each POST /api/verify
 * runs signature checks and spawns the Python reference verifier.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type http from 'node:http';
import type { AddressInfo } from 'node:net';
import { FixedWindowLimiter, clientAddress, clientKey } from './rate-limit.js';
import { createVerifyServer, type VerifyServerConfig } from './server.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(here, '..', '..', 'vectors', 'conformance.json'), 'utf8'));
const valid = vectors.cases.find((c: { name: string }) => c.name === 'valid-access');
const body = JSON.stringify({ attestation: valid.attestation, grant: valid.grant, logSegment: valid.logSegment });

const servers: http.Server[] = [];
after(() => { for (const s of servers) s.close(); });

async function start(config: VerifyServerConfig) {
  const server = createVerifyServer(config);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => { r(); }));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const verifyAt = (base: string, headers: Record<string, string> = {}) =>
  fetch(`${base}/api/verify`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body });

test('a client over the limit gets 429 with Retry-After, and the page still loads', async () => {
  const base = await start({ rateLimit: { limit: 2, windowMs: 60_000 } });
  assert.equal((await verifyAt(base)).status, 200);
  assert.equal((await verifyAt(base)).status, 200);
  const refused = await verifyAt(base);
  assert.equal(refused.status, 429);
  const wait = Number(refused.headers.get('retry-after'));
  assert.ok(wait >= 1 && wait <= 60, `Retry-After ${wait}`);
  assert.match(((await refused.json()) as any).error, /Too many verifications/);
  assert.equal((await fetch(`${base}/api/demos`)).status, 200, 'only verification is limited');
});

test('X-Forwarded-For is ignored unless a proxy is trusted, so it cannot dodge the limit', async () => {
  const base = await start({ rateLimit: { limit: 1, windowMs: 60_000 } });
  assert.equal((await verifyAt(base, { 'x-forwarded-for': '203.0.113.1' })).status, 200);
  assert.equal((await verifyAt(base, { 'x-forwarded-for': '203.0.113.2' })).status, 429);
});

test('behind a trusted proxy, each forwarded client has its own limit', async () => {
  const base = await start({ rateLimit: { limit: 1, windowMs: 60_000 }, trustProxyHops: 1 });
  assert.equal((await verifyAt(base, { 'x-forwarded-for': '203.0.113.1' })).status, 200);
  assert.equal((await verifyAt(base, { 'x-forwarded-for': '203.0.113.2' })).status, 200);
  assert.equal((await verifyAt(base, { 'x-forwarded-for': '203.0.113.1' })).status, 429);
  // A client prepending its own entry does not change what the proxy appended.
  assert.equal((await verifyAt(base, { 'x-forwarded-for': '198.51.100.7, 203.0.113.2' })).status, 429);
});

test('a busy reference verifier skips the cross-check, never the verdict', async () => {
  const base = await start({ maxCrosschecks: 0 });
  const r = (await (await verifyAt(base)).json()) as any;
  assert.equal(r.verdict.ok, true);
  assert.equal(r.crosscheck.agrees, null);
  assert.match(r.crosscheck.error, /busy/);
});

test('the limiter counts per key and resets each window', () => {
  const l = new FixedWindowLimiter(2, 1000);
  assert.equal(l.take('a', 0), 0);
  assert.equal(l.take('a', 10), 0);
  assert.equal(l.take('a', 20), 1, 'refused, with seconds until the window resets');
  assert.equal(l.take('b', 20), 0, 'another client is unaffected');
  assert.equal(l.take('a', 1000), 0, 'a new window');
  assert.equal(l.take('a', 1999), 0);
  assert.equal(l.take('a', 1999), 1);
});

test('past its client cap the limiter sweeps, then makes new clients share one bucket', () => {
  const l = new FixedWindowLimiter(1, 1000, 2);
  assert.equal(l.take('a', 0), 0);
  assert.equal(l.take('b', 0), 0);
  assert.equal(l.take('c', 0), 0, 'the overflow bucket admits its first request');
  assert.equal(l.take('d', 0), 1, 'and then holds every other new client to the same limit');
  assert.equal(l.size, 3);
  assert.equal(l.take('e', 1000), 0, 'expired windows are swept to make room');
  assert.ok(l.size <= 3);
});

test('the limiter refuses settings that would disable it by accident', () => {
  assert.throws(() => new FixedWindowLimiter(0, 1000), /limit/);
  assert.throws(() => new FixedWindowLimiter(1.5, 1000), /limit/);
  assert.throws(() => new FixedWindowLimiter(1, 0), /windowMs/);
});

test('IPv6 clients are counted per /64, IPv4-mapped addresses as IPv4', () => {
  assert.equal(clientKey('192.0.2.7'), '192.0.2.7');
  assert.equal(clientKey('::ffff:192.0.2.7'), '192.0.2.7');
  assert.equal(clientKey('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(clientKey('2001:db8:1:2::9'), '2001:db8:1:2::/64');
  assert.equal(clientKey('2001:0DB8:0001:0002:aaaa::1'), '2001:db8:1:2::/64');
  assert.equal(clientKey('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(clientKey('fe80::1%eth0'), 'fe80:0:0:0::/64');
  assert.equal(clientKey('::1'), '0:0:0:0::/64');
});

test('the client address is taken that many hops back, never from the left of X-Forwarded-For', () => {
  const req = (peer: string | undefined, xff?: string) =>
    ({ socket: { remoteAddress: peer }, headers: xff === undefined ? {} : { 'x-forwarded-for': xff } }) as unknown as http.IncomingMessage;
  assert.equal(clientAddress(req('10.0.0.1', '1.1.1.1'), 0), '10.0.0.1');
  assert.equal(clientAddress(req('10.0.0.1', 'spoof, 1.1.1.1'), 1), '1.1.1.1');
  assert.equal(clientAddress(req('10.0.0.1', 'spoof, 1.1.1.1, 10.0.0.2'), 2), '1.1.1.1');
  assert.equal(clientAddress(req('10.0.0.1'), 1), '10.0.0.1', 'no header: the peer');
  assert.equal(clientAddress(req('10.0.0.1', '1.1.1.1'), 5), '1.1.1.1', 'more hops than entries: the furthest');
  assert.equal(clientAddress(req(undefined), 0), 'unknown');
});
