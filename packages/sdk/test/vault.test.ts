/**
 * Vault custody in @nexifuse/sdk - mocked transit HTTP + in-process FakeVault for
 * signer/decryptor round-trips (no real Vault required).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  VaultTransitClient,
  InMemoryDidKeyDirectory,
  VaultRsaSigner,
  VaultRsaDecryptor,
  provisionRsaIdentity,
  createVaultKeyAdapters,
  seal,
  open,
  defaultVaultKeyName,
  verifyCompact,
  type VaultTransit,
  NexiFuseError,
} from '../src/index.js';

/** In-memory stand-in for Vault transit - stores plaintext under a fake ciphertext id. */
class FakeVault implements VaultTransit {
  #store = new Map<string, Buffer>();
  #n = 0;
  keys = new Set<string>();

  async ensureKey(keyName: string): Promise<void> {
    this.keys.add(keyName);
  }

  async encrypt(keyName: string, plaintext: Buffer): Promise<string> {
    if (!this.keys.has(keyName)) this.keys.add(keyName);
    const id = `vault:v1:fake-${++this.#n}`;
    this.#store.set(id, Buffer.from(plaintext));
    return id;
  }

  async decrypt(_keyName: string, ciphertext: string): Promise<Buffer> {
    const b = this.#store.get(ciphertext);
    if (!b) throw new Error(`unknown ciphertext ${ciphertext}`);
    return Buffer.from(b);
  }
}

test('VaultTransitClient.fromEnv requires VAULT_ADDR and VAULT_TOKEN', () => {
  assert.throws(
    () => VaultTransitClient.fromEnv({}),
    (e: unknown) => e instanceof NexiFuseError && e.code === 'vault_config',
  );
  assert.throws(
    () => VaultTransitClient.fromEnv({ VAULT_ADDR: 'http://127.0.0.1:8200' }),
    (e: unknown) => e instanceof NexiFuseError && e.code === 'vault_config',
  );
});

test('VaultTransitClient.fromEnv builds a client from host env', () => {
  const c = VaultTransitClient.fromEnv({
    VAULT_ADDR: 'https://vault.example:8200/',
    VAULT_TOKEN: 's.token',
    VAULT_TRANSIT_MOUNT: 'transit-prod',
  });
  assert.equal(c.addr, 'https://vault.example:8200');
  assert.equal(c.mount, 'transit-prod');
});

test('VaultTransitClient.encrypt/decrypt call the transit HTTP API', async () => {
  const calls: { url: string; body: unknown }[] = [];
  const fetchMock: typeof fetch = async (input, init) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url, body });
    if (url.endsWith('/encrypt/patient-rsa-u1')) {
      return new Response(JSON.stringify({ data: { ciphertext: 'vault:v1:abc' } }), { status: 200 });
    }
    if (url.endsWith('/decrypt/patient-rsa-u1')) {
      return new Response(
        JSON.stringify({ data: { plaintext: Buffer.from('hello').toString('base64') } }),
        { status: 200 },
      );
    }
    return new Response('nope', { status: 404 });
  };

  const vault = new VaultTransitClient({
    addr: 'https://vault.test',
    token: 't',
    fetch: fetchMock,
  });

  const ct = await vault.encrypt('patient-rsa-u1', Buffer.from('hello'));
  assert.equal(ct, 'vault:v1:abc');
  const pt = await vault.decrypt('patient-rsa-u1', 'vault:v1:abc');
  assert.equal(pt.toString(), 'hello');
  assert.equal(calls.length, 2);
  assert.match(calls[0]!.url, /\/v1\/transit\/encrypt\/patient-rsa-u1$/);
});

test('VaultTransitClient.ensureKey is idempotent on already-exists', async () => {
  let n = 0;
  const fetchMock: typeof fetch = async () => {
    n++;
    return new Response(JSON.stringify({ errors: ['key already exists'] }), { status: 400 });
  };
  const vault = new VaultTransitClient({ addr: 'https://vault.test', token: 't', fetch: fetchMock });
  await vault.ensureKey('patient-rsa-u1');
  assert.equal(n, 1);
});

test('defaultVaultKeyName matches Hub convention', () => {
  assert.equal(defaultVaultKeyName('42'), 'patient-rsa-42');
});

test('provisionRsaIdentity wraps a private key and VaultRsaSigner signs', async () => {
  const vault = new FakeVault();
  const dir = new InMemoryDidKeyDirectory();
  const { row } = await provisionRsaIdentity({
    vault,
    did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3',
    userId: 'u1',
  });
  dir.put(row);

  assert.match(row.encryptedPrivateKey, /^vault:v1:/);
  assert.match(row.publicKeyPem, /BEGIN PUBLIC KEY/);
  assert.ok(vault.keys.has('patient-rsa-u1'));

  const signer = new VaultRsaSigner(row.did, dir, vault);
  const jws = await signer.signPayload(Buffer.from('{"hello":1}'));
  assert.equal(jws.split('.').length, 3);
  assert.equal(signer.alg, 'RS256');
});

test('VaultRsaDecryptor opens a sealed record for the Vault-held DID', async () => {
  const vault = new FakeVault();
  const dir = new InMemoryDidKeyDirectory();
  const { row, publicKeyPem } = await provisionRsaIdentity({
    vault,
    did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3',
    userId: 'u1',
  });
  dir.put(row);

  const sealed = seal(Buffer.from('PHI-ish payload'), [
    { did: row.did, kid: `${row.did}#key-1`, alg: 'RSA-OAEP-256', publicKeyPem },
  ]);
  const plain = await open(sealed, new VaultRsaDecryptor(row.did, dir, vault));
  assert.equal(plain.toString(), 'PHI-ish payload');
});

test('createVaultKeyAdapters wires resolver + encKeys + signer/decryptor', async () => {
  const vault = new FakeVault();
  const dir = new InMemoryDidKeyDirectory();
  const { row } = await provisionRsaIdentity({
    vault,
    did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131',
    userId: 'agent-1',
  });
  dir.put(row);

  const keys = createVaultKeyAdapters(vault, dir);
  const doc = await keys.resolver.resolve(row.did);
  assert.equal(doc?.verificationMethod[0]?.alg, 'RS256');

  const enc = await keys.encKeys.encKeyFor(row.did);
  assert.equal(enc?.alg, 'RSA-OAEP-256');

  const jws = await keys.signerFor(row.did).signPayload(Buffer.from('x'));
  assert.ok(jws.includes('.'));

  // Public key from directory must verify the JWS (prove recover-from-Vault worked).
  const pub = crypto.createPublicKey(row.publicKeyPem);
  assert.equal(verifyCompact(jws, pub).ok, true);
});

test('a plaintext Vault address is refused - the token would travel in clear', () => {
  for (const addr of ['http://vault.internal:8200', 'http://10.0.0.5:8200', 'ftp://vault', 'not a url']) {
    assert.throws(
      () => new VaultTransitClient({ addr, token: 't' }),
      /plaintext Vault address|must be http|not a valid URL/,
      `${addr} must be refused`,
    );
  }
});

test('loopback over http is allowed for local development', () => {
  for (const addr of ['http://127.0.0.1:8200', 'http://localhost:8200', 'http://[::1]:8200']) {
    assert.doesNotThrow(() => new VaultTransitClient({ addr, token: 't' }), `${addr} must be allowed`);
  }
});
