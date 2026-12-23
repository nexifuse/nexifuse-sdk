/**
 * Example: a hospital ETL job as a CI/CD gate.
 *
 * The job reads a batch of records and emits a derived dataset. Every access must
 * produce a PASSING attestation; if any one fails to verify, the job exits non-zero
 * and a CI pipeline blocks the deploy/data-job. Then it anchors the whole batch with
 * a SINGLE Merkle root (one notarization for millions of receipts).
 *
 * Run: npx tsx examples/etl-job.mts
 */
import {
  createLocalDeployment,
  anchorBatch,
  NoopAnchorPublisher,
  inputsHashOf,
  verify,
} from '../packages/sdk/src/index.js';

const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human', seed: 'p1' });
const etl = dep.registerIdentity({ did: 'did:nxid:e9d882d5-bb52-5b08-a1ae-34ba1d0344b6', role: 'LAB_TECHNICIAN', kind: 'service', seed: 'etl' });

const DRAWS = [1001, 1002, 1003, 1004, 1005];
for (const drawId of DRAWS) {
  dep.putRecord({ drawId, recordType: 'laboratory', ciphertext: `ENC(labs-${drawId})` });
  await dep.issueGrant({ patient, grantee: etl.did, drawId, scope: ['Observation'], purpose: ['operations'] });
}

const nxf = dep.clientFor(etl, { actor: { role: 'LAB_TECHNICIAN', kind: 'service' } });

console.log('ETL: accessing batch under purpose=operations, scope=[Observation]\n');
const attestations = [];
for (const drawId of DRAWS) {
  const { record, attestation } = await nxf.access({
    subject: patient.did,
    resource: { drawId, recordType: 'laboratory', fhir: ['Observation'] },
    purpose: 'operations',
    scope: { fhir: ['Observation'] },
  });
  // ... transform record.ciphertext locally (decryption happens with a key the SDK never sees) ...
  void record;
  attestations.push(attestation);
  console.log(`  draw:${drawId}  -> ${attestation.id}`);
}

// CI GATE: re-verify every attestation independently. Fail the job if any is not compliant.
console.log('\nCI gate: verifying every access is compliant…');
const ctx = { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all() };
let failures = 0;
for (const att of attestations) {
  const v = await verify(att, ctx);
  console.log(`  ${v.ok ? 'PASS' : 'FAIL'}  ${att.id}${v.ok ? '' : '  - ' + v.reasons.join('; ')}`);
  if (!v.ok) failures++;
}
if (failures > 0) {
  console.error(`\n✗ ${failures} non-compliant access(es) - blocking the job (exit 1).`);
  process.exit(1);
}

// One Merkle root for the whole batch -> a single (opt-in) notarization.
const entries = await dep.log.all();
const batch = await anchorBatch(entries, new NoopAnchorPublisher('midnight'));
console.log(`\n✓ ${attestations.length} accesses, all compliant.`);
console.log(`Batch anchored with ONE root: ${batch.root}`);
console.log(`  (would be a single on-chain write for the entire batch - not ${entries.length} writes)`);

// Bonus: the derived dataset itself gets action attestations bound to its inputs - one per
// source record, because consent is granted per record.
const derived = { rows: DRAWS.length, summary: 'cohort lab averages' };
void derived; // the dataset itself never leaves this process
const inputsHash = inputsHashOf({ draws: DRAWS, attestations: attestations.map((a) => a.id) });
console.log(`\nDerived dataset attestations (each binds ${inputsHash.slice(0, 23)}…):`);
for (const drawId of DRAWS) {
  const derivedAtt = await nxf.attest({
    action: 'derive',
    subject: patient.did,
    resource: { drawId },
    purpose: 'operations',
    scope: { fhir: ['Observation'] },
    inputsHash,
  });
  console.log(`  draw:${drawId}  -> ${derivedAtt.id}`);
}
console.log('No PHI in any attestation:', !JSON.stringify(attestations).includes('ENC('));
