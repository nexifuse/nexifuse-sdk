/**
 * Midnight / Arkhia proof-server config — project-owned URLs, no SDK localhost default.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  LOCAL_PROOF_SERVER,
  DEFAULT_ARKHIA_BASE,
  ARKHIA_SPONSORED_HEADER,
  arkhiaNetworkFor,
  arkhiaZkPaasUrl,
  arkhiaProveTxUrl,
  arkhiaProveBatchUrl,
  resolveProofServer,
  resolveMidnightEndpoints,
  proofServerFromEnv,
  parseMidnightNetwork,
  TransportRecorder,
} from '../src/index.js';

test('arkhiaNetworkFor maps Midnight networks onto Arkhia path segments', () => {
  assert.equal(arkhiaNetworkFor('mainnet'), 'mainnet');
  assert.equal(arkhiaNetworkFor('preprod'), 'testnet');
  assert.equal(arkhiaNetworkFor('testnet'), 'testnet');
  assert.equal(arkhiaNetworkFor('preview'), 'testnet');
  assert.equal(arkhiaNetworkFor('undeployed'), 'testnet');
});

test('arkhiaZkPaasUrl builds starter.arkhia.io base (no /prove-tx)', () => {
  const url = arkhiaZkPaasUrl({ apiKey: 'KEY123', network: 'testnet' });
  assert.equal(url, `${DEFAULT_ARKHIA_BASE}/midnight/zkpaas/testnet/KEY123`);
  assert.equal(arkhiaProveTxUrl({ apiKey: 'KEY123', network: 'testnet' }), `${url}/prove-tx`);
  assert.equal(arkhiaProveBatchUrl({ apiKey: 'KEY123', network: 'testnet' }), `${url}/prove-batch`);
});

test('arkhiaZkPaasUrl rejects empty api key', () => {
  assert.throws(() => arkhiaZkPaasUrl({ apiKey: '  ' }), /apiKey/);
});

test('resolveProofServer prefers explicit URL over Arkhia', () => {
  const url = resolveProofServer({
    proofServer: 'https://proof.example/custom/',
    arkhiaApiKey: 'ignored',
  });
  assert.equal(url, 'https://proof.example/custom');
});

test('resolveProofServer maps local shorthand to LOCAL_PROOF_SERVER', () => {
  assert.equal(resolveProofServer({ proofServer: 'local' }), LOCAL_PROOF_SERVER);
  assert.equal(resolveProofServer({ proofServer: 'localhost' }), LOCAL_PROOF_SERVER);
});

test('resolveProofServer builds Arkhia URL when only api key is set', () => {
  const url = resolveProofServer({ arkhiaApiKey: 'abc', network: 'preprod' });
  assert.equal(url, `${DEFAULT_ARKHIA_BASE}/midnight/zkpaas/testnet/abc`);
});

test('resolveProofServer does NOT default to localhost', () => {
  assert.throws(() => resolveProofServer({}), /not configured/);
  assert.throws(() => resolveProofServer({ network: 'mainnet' }), /not configured/);
});

test('resolveMidnightEndpoints wires preprod indexer + Arkhia proof server', () => {
  const ep = resolveMidnightEndpoints({
    network: 'preprod',
    arkhiaApiKey: 'pk_test',
  });
  assert.equal(ep.network, 'preprod');
  assert.match(ep.indexer, /indexer\.preprod\.midnight/);
  assert.equal(ep.proofServer, `${DEFAULT_ARKHIA_BASE}/midnight/zkpaas/testnet/pk_test`);
});

test('resolveMidnightEndpoints wires mainnet RPC with rpcApiKey', () => {
  const ep = resolveMidnightEndpoints({
    network: 'mainnet',
    rpcApiKey: 'mk_live',
    proofServer: 'https://starter.arkhia.io/midnight/zkpaas/mainnet/pk_main',
  });
  assert.equal(ep.node, 'https://rpc.mainnet.midnight.foundation/v1/mk_live');
  assert.match(ep.indexer, /indexer\.mainnet\.midnight/);
  assert.match(ep.proofServer, /\/mainnet\/pk_main$/);
});

test('mainnet without an RPC key or node URL fails at resolution, not at the node', () => {
  const proofServer = 'https://starter.arkhia.io/midnight/zkpaas/mainnet/pk_main';
  assert.throws(() => resolveMidnightEndpoints({ network: 'mainnet', proofServer }), /mainnet needs rpcApiKey/);
  const own = resolveMidnightEndpoints({ network: 'mainnet', proofServer, node: 'https://rpc.example/v1' });
  assert.equal(own.node, 'https://rpc.example/v1');
});

test('proofServerFromEnv reads ARKHIA_API_KEY and MIDNIGHT_PROOF_SERVER', () => {
  assert.equal(
    proofServerFromEnv({ ARKHIA_API_KEY: 'envkey', MIDNIGHT_NETWORK: 'preprod' }),
    `${DEFAULT_ARKHIA_BASE}/midnight/zkpaas/testnet/envkey`,
  );
  assert.equal(
    proofServerFromEnv({
      MIDNIGHT_PROOF_SERVER: 'https://custom.proof',
      ARKHIA_API_KEY: 'ignored',
    }),
    'https://custom.proof',
  );
  assert.equal(proofServerFromEnv({ MIDNIGHT_PROOF_SERVER: 'local' }), LOCAL_PROOF_SERVER);
});

test('parseMidnightNetwork validates known ids', () => {
  assert.equal(parseMidnightNetwork('MainNet'), 'mainnet');
  assert.equal(parseMidnightNetwork(undefined), undefined);
  assert.throws(() => parseMidnightNetwork('devnet'), /Unsupported/);
});

test('ARKHIA_SPONSORED_HEADER is the documented sponsored-wallet flag', () => {
  assert.equal(ARKHIA_SPONSORED_HEADER, 'sponsored');
});

test('proof-server egress recorder still carries commitments only (no PHI)', () => {
  const PHI = 'PHI_SECRET_SHOULD_NOT_LEAVE';
  const dep = new TransportRecorder();
  dep.send({
    host: 'starter.arkhia.io',
    kind: 'proof-server',
    payload: { commitment: 'sha256:' + 'a'.repeat(64) },
  });
  assert.equal(JSON.stringify(dep.nonHubPayloads()).includes(PHI), false);
});
