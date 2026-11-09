/**
 * No-PHI-egress (tenet §5, brief §9). Asserts that:
 *  - the Attestation itself carries no record bytes (refs/hashes/codes only);
 *  - any outbound payload to a NON-Hub host (proof server / anchor witness)
 *    contains zero record bytes;
 *  - the anchor witness receives ONLY a Merkle root (a hash), never per-entry data.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLocalDeployment,
  anchorBatch,
  AnchorPublisher,
  type AnchorReceipt,
} from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';
const clock = () => new Date(AT);

// A very recognizable PHI marker we can grep outbound payloads for.
const PHI = 'PHI_SECRET_GLUCOSE_182_mg_dL_PATIENT_JANE_DOE';

async function setup() {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:93909583-a103-57a4-9599-6660369caec4', role: 'PATIENT', kind: 'human', seed: 'phi' });
  const agent = dep.registerIdentity({ did: 'did:nxid:f8f2f477-a6ba-54bc-91a4-01024ff10e52', role: 'AGENT', kind: 'agent', seed: 'phiA' });
  // The record ciphertext deliberately embeds the PHI marker (as if not encrypted) - worst case.
  dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: PHI });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock });
  return { dep, patient, agent, nxf };
}

test('attestation contains no PHI - only refs/hashes/codes', async () => {
  const { nxf, patient } = await setup();
  const { record, attestation } = await nxf.access({
    subject: patient.did, resource: { drawId: 1423, recordType: 'laboratory', fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  assert.equal(record.ciphertext, PHI, 'record still carries content on the Hub↔caller path');
  const serialized = JSON.stringify(attestation);
  assert.equal(serialized.includes(PHI), false, 'attestation must not contain record bytes');
  // It SHOULD reference the record by drawId/type.
  assert.equal(attestation.resource.drawId, 1423);
  assert.equal(attestation.resource.recordType, 'laboratory');
});

test('attest(derive) binds inputs by hash, never the inputs themselves', async () => {
  const { nxf, patient } = await setup();
  const { inputsHashOf } = await import('../src/index.js');
  const inputsHash = inputsHashOf({ note: PHI }); // caller hashes locally
  const att = await nxf.attest({ action: 'derive', subject: patient.did, resource: { drawId: 1423 }, purpose: 'treatment', scope: { fhir: ['Observation'] }, inputsHash });
  const serialized = JSON.stringify(att);
  assert.equal(serialized.includes(PHI), false);
  assert.equal(att.binding?.inputsHash, inputsHash);
});

test('outbound to non-Hub hosts (anchor witness) carries only a Merkle root', async () => {
  const { dep, nxf, patient } = await setup();
  await nxf.access({ subject: patient.did, resource: { drawId: 1423, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });

  // A witness that records exactly what bytes it received.
  const received: string[] = [];
  const witness: AnchorPublisher = {
    network: 'midnight',
    async publish(root: string): Promise<AnchorReceipt> {
      dep.transport.send({ host: 'proof.nexifuse.io', kind: 'anchor', payload: { root } });
      received.push(root);
      return { txRef: 'midnight:tx:abc' };
    },
  };
  const entries = await dep.log.all();
  const res = await anchorBatch(entries, witness);

  // The witness saw only the root, which is a sha256 ref - not PHI, not even an entry.
  assert.equal(received.length, 1);
  assert.match(received[0]!, /^sha256:[0-9a-f]{64}$/);
  assert.equal(received[0], res.root);
  for (const payload of dep.transport.nonHubPayloads()) {
    assert.equal(JSON.stringify(payload).includes(PHI), false, 'no PHI in any non-Hub payload');
  }
});

test('every non-Hub payload recorded this session is PHI-free', async () => {
  const { dep, nxf, patient } = await setup();
  await nxf.access({ subject: patient.did, resource: { drawId: 1423, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });
  // Simulate an Arkhia ZkPaaS prove-tx call carrying only a commitment (never PHI).
  dep.transport.send({ host: 'starter.arkhia.io', kind: 'proof-server', payload: { commitment: 'sha256:' + 'c'.repeat(64) } });
  const blob = JSON.stringify(dep.transport.nonHubPayloads());
  assert.equal(blob.includes(PHI), false);
});
