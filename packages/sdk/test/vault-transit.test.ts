import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  VaultTransitSigner,
  VaultTransitDecryptor,
  VaultRsaSigner,
  VaultRsaDecryptor,
  InMemoryDidKeyDirectory,
  provisionNativeRsaIdentity,
  createVaultTransitKeyAdapters,
  verifyCompact,
  assertLocalKeyCustodyAllowed,
  generateEd25519Signer,
  type VaultTransit,
} from '../src/index.js';

function withProdEnv<T>(fn: () => T): T {
  const prev = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    return fn();
  } finally {
    if (prev === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prev;
  }
}

// A stand-in for Vault: the private key lives ONLY here, never crosses into the SDK.
function mockVault(privateKey: crypto.KeyObject, alg: 'RS256' | 'EdDSA') {
  const calls = { sign: 0, decrypt: 0, encrypt: 0, decryptAsymmetric: 0 };
  const vault: VaultTransit = {
    async encrypt() { calls.encrypt++; throw new Error('encrypt must not be used'); },
    async decrypt() { calls.decrypt++; throw new Error('PEM decrypt must not be used (would materialize the key)'); },
    async sign(_keyName, input, a) {
      calls.sign++;
      assert.equal(a, alg);
      return alg === 'RS256' ? crypto.sign('sha256', input, privateKey) : crypto.sign(null, input, privateKey);
    },
    async decryptAsymmetric(_keyName, _ciphertext) {
      calls.decryptAsymmetric++;
      return Buffer.from('unwrapped-content-key');
    },
  };
  return { vault, calls };
}

test('VaultTransitSigner (EdDSA): signs via Vault, key never materializes', async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const { vault, calls } = mockVault(privateKey, 'EdDSA');

  const signer = new VaultTransitSigner('did:nxid:1a16720d-f213-5d9c-ad2b-18a1d1eefb13', 'transit-key-x', vault, 'EdDSA');
  const jws = await signer.signPayload(Buffer.from('the signing payload'));

  assert.equal(verifyCompact(jws, publicKey).ok, true, 'signature verifies against the public key');
  assert.equal(calls.sign, 1, 'signing went through Vault');
  assert.equal(calls.decrypt, 0, 'no PEM was ever decrypted/materialized in-process');
});

test('VaultTransitSigner (RS256): signs via Vault, verifies with the public key', async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { vault, calls } = mockVault(privateKey, 'RS256');

  const signer = new VaultTransitSigner('did:nxid:4d883348-ec9a-5072-8552-cf1c9119ceed', 'transit-key-r', vault, 'RS256');
  const jws = await signer.signPayload(Buffer.from('another payload'));

  assert.equal(verifyCompact(jws, publicKey).ok, true);
  assert.equal(calls.sign, 1);
  assert.equal(calls.decrypt, 0);
});

test('VaultTransitDecryptor: unwrap goes through Vault, no key in-process', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { vault, calls } = mockVault(privateKey, 'RS256');

  const dec = new VaultTransitDecryptor('did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', 'transit-key-p', vault);
  const out = await dec.unwrap({ alg: 'RSA-OAEP-256', value: Buffer.from('ciphertext').toString('base64') });

  assert.equal(out.toString(), 'unwrapped-content-key');
  assert.equal(calls.decryptAsymmetric, 1, 'unwrap ran inside Vault');
  assert.equal(calls.decrypt, 0, 'no PEM materialization path was used');
});

test('VaultTransitSigner refuses a transit client without native sign()', () => {
  const noSign = { async encrypt() { return ''; }, async decrypt() { return Buffer.alloc(0); } } as VaultTransit;
  assert.throws(() => new VaultTransitSigner('did:x', 'k', noSign), /sign is not implemented/);
});

// ---- Production guard ----

test('production key-custody guard refuses Local* in prod, allows dev + explicit escape', () => {
  assert.throws(() => {
    assertLocalKeyCustodyAllowed('LocalKeySigner', { NODE_ENV: 'production' });
  }, /must not be used in production/);
  assert.doesNotThrow(() => {
    assertLocalKeyCustodyAllowed('LocalKeySigner', {});
  });
  assert.doesNotThrow(() => {
    assertLocalKeyCustodyAllowed('LocalKeySigner', { NODE_ENV: 'development' });
  });
  assert.doesNotThrow(() => {
    assertLocalKeyCustodyAllowed('LocalKeySigner', { NODE_ENV: 'production', NEXIFUSE_ALLOW_LOCAL_KEYS: '1' });
  });
});

test('LocalKeySigner constructor throws under NODE_ENV=production', () => {
  withProdEnv(() => {
    assert.throws(() => generateEd25519Signer('did:nxid:85cb10f7-9bf3-55a0-a8ef-0c574eb20713#key-1'), /must not be used in production/);
  });
});

// ---- Migration: the materializing Vault adapters are refused in prod ----

test('VaultRsaSigner/Decryptor (PEM-materializing) refuse to construct in production', () => {
  const dir = new InMemoryDidKeyDirectory();
  const vault = { async encrypt() { return ''; }, async decrypt() { return Buffer.alloc(0); } } as VaultTransit;
  withProdEnv(() => {
    assert.throws(() => new VaultRsaSigner('did:x', dir, vault), /VaultRsaSigner materializes/);
    assert.throws(() => new VaultRsaDecryptor('did:x', dir, vault), /VaultRsaDecryptor materializes/);
  });
  // ...but the native-transit adapters construct fine in prod (key never materializes).
  const nativeVault = {
    async encrypt() { return ''; },
    async decrypt() { return Buffer.alloc(0); },
    async sign() { return Buffer.alloc(0); },
    async decryptAsymmetric() { return Buffer.alloc(0); },
  } as VaultTransit;
  withProdEnv(() => {
    assert.doesNotThrow(() => new VaultTransitSigner('did:x', dir, nativeVault));
    assert.doesNotThrow(() => new VaultTransitDecryptor('did:x', dir, nativeVault));
  });
});

// ---- Native provisioning: the key is generated IN Vault, only the public half returns ----

test('provisionNativeRsaIdentity: key made in Vault, wired adapters sign with no materialization', async () => {
  // A Vault that owns an RSA key internally; getPublicKey exposes only the public PEM.
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const calls = { ensure: 0, getPublic: 0, sign: 0, decrypt: 0 };
  const vault: VaultTransit = {
    async encrypt() { throw new Error('native path must not wrap a PEM'); },
    async decrypt() { calls.decrypt++; throw new Error('native path must not materialize a PEM'); },
    async ensureAsymmetricKey() { calls.ensure++; },
    async getPublicKey() { calls.getPublic++; return publicPem; },
    async sign(_k, input) { calls.sign++; return crypto.sign('sha256', input, privateKey); },
    async decryptAsymmetric() { return Buffer.from('k'); },
  };

  const { row } = await provisionNativeRsaIdentity({ vault, did: 'did:nxid:06275353-8d70-5011-8ad0-470d8956294e', userId: 'u-native' });
  assert.equal(calls.ensure, 1, 'key was created inside Vault');
  assert.equal(calls.getPublic, 1);
  assert.equal(row.publicKeyPem, publicPem);
  assert.equal(row.encryptedPrivateKey, '', 'no wrapped private key is stored for a native key');

  const dir = new InMemoryDidKeyDirectory();
  dir.put(row);
  const adapters = createVaultTransitKeyAdapters(vault, dir);
  const jws = await adapters.signerFor(row.did).signPayload(Buffer.from('receipt-bytes'));

  assert.equal(verifyCompact(jws, publicKey).ok, true, 'the native signature verifies against the Vault public key');
  assert.equal(calls.sign, 1);
  assert.equal(calls.decrypt, 0, 'no PEM was ever decrypted in-process');
});
