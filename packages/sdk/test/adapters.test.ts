/**
 * The adapter layer: DID resolution, Vault transit transport, RSA provisioning and
 * the anchor publishers. None of this decides a verdict, but all of it decides what
 * a verdict is computed FROM - a resolver that returns the wrong key, or a transit
 * client that swallows an HTTP error, turns a sound verifier into an unsound one.
 * These cover the error and fallback paths the happy-path suites never take.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  InMemoryDidResolver,
  VaultTransitClient,
  NoopAnchorPublisher,
  MidnightAnchorPublisher,
  provisionRsaIdentity,
  type DidDocument,
} from '../src/index.js';

const DID = 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816';
const KID = `${DID}#key-1`;
const { publicKey } = crypto.generateKeyPairSync('ed25519');
const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

// --- InMemoryDidResolver ----------------------------------------------------------

test('a registered key resolves by its exact kid', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const k = await r.resolveKey(KID);
  assert.ok(k);
  assert.equal(k.export({ type: 'spki', format: 'pem' }).toString(), pem);
});

test('a kid with no fragment falls back to the first verification method', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const k = await r.resolveKey(DID); // no "#key-1"
  assert.ok(k, 'a bare DID should resolve to its first key');
});

test('an unknown DID or kid resolves to null, never a guess', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  assert.equal(await r.resolveKey('did:nxid:8af23f70-177e-50d4-a9af-7fe28455e9cc#key-1'), null);
  assert.equal(await r.resolveKey('did:nxid:8af23f70-177e-50d4-a9af-7fe28455e9cc'), null);
  assert.equal(await r.resolve('did:nxid:8af23f70-177e-50d4-a9af-7fe28455e9cc'), null);
});

test('resolve() returns the document with its verification methods', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const doc = await r.resolve(DID);
  assert.equal(doc?.id, DID);
  assert.equal(doc?.verificationMethod[0]?.id, KID);
  assert.equal(doc?.verificationMethod[0]?.controller, DID);
  assert.equal(doc?.verificationMethod[0]?.alg, 'EdDSA');
});

test('re-registering the same kid replaces it rather than duplicating', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const { publicKey: other } = crypto.generateKeyPairSync('ed25519');
  r.registerKey(DID, KID, other, 'EdDSA');
  const doc = await r.resolve(DID);
  assert.equal(doc?.verificationMethod.length, 1, 'rotating a key must not leave the old one resolvable');
  const k = await r.resolveKey(KID);
  assert.equal(
    k!.export({ type: 'spki', format: 'pem' }).toString(),
    other.export({ type: 'spki', format: 'pem' }).toString(),
    'the newest key must win',
  );
});

test('a second kid is added alongside the first', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const { publicKey: second } = crypto.generateKeyPairSync('ed25519');
  r.registerKey(DID, `${DID}#key-2`, second, 'EdDSA');
  const doc = await r.resolve(DID);
  assert.equal(doc?.verificationMethod.length, 2);
});

test('snapshot round-trips through fromSnapshot (the evidence-bundle path)', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const snap = r.snapshot();
  assert.equal(snap.length, 1);

  const revived = InMemoryDidResolver.fromSnapshot(snap);
  const k = await revived.resolveKey(KID);
  assert.equal(k!.export({ type: 'spki', format: 'pem' }).toString(), pem, 'the revived key must match');
});

test('a snapshot is a copy - mutating it does not reach back into the resolver', async () => {
  const r = new InMemoryDidResolver();
  r.registerKey(DID, KID, publicKey, 'EdDSA');
  const snap = r.snapshot();
  snap[0]!.verificationMethod[0]!.publicKeyPem = 'TAMPERED';
  const doc = await r.resolve(DID);
  assert.notEqual(doc?.verificationMethod[0]?.publicKeyPem, 'TAMPERED');
});

test('register() accepts a whole document', async () => {
  const doc: DidDocument = {
    id: DID,
    verificationMethod: [{ id: KID, controller: DID, publicKeyPem: pem, alg: 'EdDSA' }],
  };
  const r = new InMemoryDidResolver();
  r.register(doc);
  assert.ok(await r.resolveKey(KID));
});

// --- VaultTransitClient -----------------------------------------------------------

const okFetch = (body: unknown, status = 200): typeof fetch =>
  async () => new Response(JSON.stringify(body), { status });

test('the positional constructor form is supported', () => {
  const c = new VaultTransitClient('https://vault.example/', 'tok', 'kv-transit');
  assert.equal(c.addr, 'https://vault.example', 'a trailing slash is normalised away');
  assert.equal(c.mount, 'kv-transit');
});

test('the mount defaults to "transit"', () => {
  assert.equal(new VaultTransitClient({ addr: 'https://v', token: 't' }).mount, 'transit');
  assert.equal(new VaultTransitClient('https://v', 't').mount, 'transit');
});

test('an address or token that is missing is refused', () => {
  assert.throws(() => new VaultTransitClient({ addr: '', token: 't' }), /address is required/);
  assert.throws(() => new VaultTransitClient({ addr: 'https://v', token: '' }), /token is required/);
});

test('an HTTP error from Vault is surfaced, never swallowed', async () => {
  const c = new VaultTransitClient({
    addr: 'https://v',
    token: 't',
    fetch: (async () => new Response('permission denied', { status: 403 })) as unknown as typeof fetch,
  });
  await assert.rejects(() => c.encrypt('k', Buffer.from('x')), /HTTP 403/);
  await assert.rejects(() => c.decrypt('k', 'ct'), /HTTP 403/);
});

test('encrypt and decrypt round-trip through the transit API shape', async () => {
  const enc = new VaultTransitClient({ addr: 'https://v', token: 't', fetch: okFetch({ data: { ciphertext: 'vault:v1:abc' } }) });
  assert.equal(await enc.encrypt('k', Buffer.from('hello')), 'vault:v1:abc');

  const dec = new VaultTransitClient({
    addr: 'https://v',
    token: 't',
    fetch: okFetch({ data: { plaintext: Buffer.from('hello').toString('base64') } }),
  });
  assert.equal((await dec.decrypt('k', 'vault:v1:abc')).toString('utf8'), 'hello');
});

test('a 204 with no body is handled (create-key returns one)', async () => {
  const c = new VaultTransitClient({
    addr: 'https://v',
    token: 't',
    fetch: (async () => new Response(null, { status: 204 })) as unknown as typeof fetch,
  });
  await assert.doesNotReject(() => c.ensureKey('k'));
});

test('an empty 200 body does not crash the JSON path', async () => {
  const c = new VaultTransitClient({
    addr: 'https://v',
    token: 't',
    fetch: (async () => new Response('', { status: 200 })) as unknown as typeof fetch,
  });
  await assert.doesNotReject(() => c.ensureKey('k'));
});

test('fromEnv honours VAULT_TRANSIT_MOUNT and falls back when it is blank', () => {
  const base = { VAULT_ADDR: 'https://v', VAULT_TOKEN: 't' };
  assert.equal(VaultTransitClient.fromEnv({ ...base, VAULT_TRANSIT_MOUNT: 'custom' }).mount, 'custom');
  assert.equal(VaultTransitClient.fromEnv({ ...base, VAULT_TRANSIT_MOUNT: '   ' }).mount, 'transit');
  assert.equal(VaultTransitClient.fromEnv(base).mount, 'transit');
});

test('fromEnv trims surrounding whitespace on the address', () => {
  const c = VaultTransitClient.fromEnv({ VAULT_ADDR: '  https://v  ', VAULT_TOKEN: '  t  ' });
  assert.equal(c.addr, 'https://v');
});

// --- provisionRsaIdentity ---------------------------------------------------------

function fakeVault(opts?: { withEnsureKey?: boolean }) {
  const calls: string[] = [];
  const v: any = {
    calls,
    async encrypt(keyName: string, pt: Buffer) {
      calls.push(`encrypt:${keyName}`);
      return `wrapped:${pt.toString('base64').slice(0, 8)}`;
    },
    async decrypt(_k: string, ct: string) {
      calls.push('decrypt');
      return Buffer.from(ct);
    },
  };
  if (opts?.withEnsureKey !== false) {
    v.ensureKey = async (k: string) => { calls.push(`ensureKey:${k}`); };
  }
  return v;
}

test('provisioning creates the transit key and wraps the private PEM', async () => {
  const vault = fakeVault();
  const out = await provisionRsaIdentity({ vault, did: DID, userId: 'u1', modulusLength: 2048 });
  assert.ok(vault.calls.includes('ensureKey:patient-rsa-u1'), 'the transit key should be created by default');
  assert.ok(vault.calls.some((c: string) => c.startsWith('encrypt:')), 'the private key must be wrapped');
  assert.match(out.publicKeyPem, /BEGIN PUBLIC KEY/);
  assert.equal(out.vaultKeyName, 'patient-rsa-u1');
  assert.equal(out.row.publicKeyPem, out.publicKeyPem, 'the row mirrors the public PEM');
  // The persisted row must hold WRAPPED bytes: a PEM here would mean the private key
  // was written to the database in the clear.
  assert.ok(!out.row.encryptedPrivateKey.includes('BEGIN'), 'the stored private key must be ciphertext, not PEM');
  assert.ok(!out.row.encryptedPrivateKey.includes('PRIVATE'), 'no private-key material in the row');
});

test('a custom transit key name is honoured', async () => {
  const vault = fakeVault();
  await provisionRsaIdentity({ vault, did: DID, userId: 'u1', vaultKeyName: 'my-key' });
  assert.ok(vault.calls.includes('ensureKey:my-key'));
});

test('key creation can be turned off explicitly', async () => {
  const vault = fakeVault();
  await provisionRsaIdentity({ vault, did: DID, userId: 'u1', ensureTransitKey: false });
  assert.ok(!vault.calls.some((c: string) => c.startsWith('ensureKey')), 'ensureKey must not be called when opted out');
});

test('a vault with no ensureKey simply skips creation', async () => {
  const vault = fakeVault({ withEnsureKey: false });
  await assert.doesNotReject(() => provisionRsaIdentity({ vault, did: DID, userId: 'u1' }));
});

test('asking for key creation without ensureKey support fails loudly', async () => {
  const vault = fakeVault({ withEnsureKey: false });
  await assert.rejects(
    () => provisionRsaIdentity({ vault, did: DID, userId: 'u1', ensureTransitKey: true }),
    /ensureKey/,
  );
});

// --- anchor publishers ------------------------------------------------------------

const ROOT = `sha256:${'a'.repeat(64)}`;

test('NoopAnchorPublisher records what it published and nothing else', async () => {
  const p = new NoopAnchorPublisher();
  assert.equal(p.network, 'local', 'the default network is "local"');
  assert.equal(p.knows(ROOT), false);
  const receipt = await p.publish(ROOT);
  assert.ok(receipt.txRef.startsWith('local:noop:'));
  assert.equal(p.knows(ROOT), true);
  assert.equal(p.knows(`sha256:${'b'.repeat(64)}`), false, 'it must not claim roots it never saw');
});

test('NoopAnchorPublisher takes a custom network label', async () => {
  const p = new NoopAnchorPublisher('testnet');
  assert.equal(p.network, 'testnet');
  assert.match((await p.publish(ROOT)).txRef, /^testnet:noop:/);
});

test('MidnightAnchorPublisher delegates the submit and posts only the root', async () => {
  const seen: string[] = [];
  const p = new MidnightAnchorPublisher(async (root) => { seen.push(root); return 'tx-123'; });
  assert.equal(p.network, 'midnight');
  assert.equal((await p.publish(ROOT)).txRef, 'tx-123');
  assert.deepEqual(seen, [ROOT], 'exactly the root, nothing per-entry');
});

test('a failing submit propagates rather than reporting a false anchor', async () => {
  const p = new MidnightAnchorPublisher(async () => { throw new Error('chain unavailable'); });
  await assert.rejects(() => p.publish(ROOT), /chain unavailable/);
});
