/**
 * Example: an LLM triage agent following the nexifuse-compliance Skill contract.
 *
 * Happy path: check_consent -> request_access -> reason -> attest the derivation.
 * Adversarial path: a prompt-injected agent tries to access a record it has no
 * consent for, and to fabricate a compliance claim - both fail closed.
 *
 * Run: npx tsx examples/triage-agent.mts
 */
import {
  createLocalDeployment,
  inputsHashOf,
  issue,
  verify,
} from '../packages/sdk/src/index.js';

const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff', role: 'PATIENT', kind: 'human', seed: 'jane' });
const agent = dep.registerIdentity({ did: 'did:nxid:7cece865-609a-5292-b805-6dbd705724fb', role: 'AGENT', kind: 'agent', seed: 'triage' });

dep.putRecord({ drawId: 42, recordType: 'observation', ciphertext: 'ENC(BP 150/95, HR 88)' });
dep.putRecord({ drawId: 99, recordType: 'observation', ciphertext: 'ENC(other patient - NOT consented)' });
await dep.issueGrant({ patient, grantee: agent.did, drawId: 42, scope: ['Observation'], purpose: ['treatment'] });

const nxf = dep.clientFor(agent);
const ctx = { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: () => dep.log.all() };
void ctx; // shown to illustrate the shape a third-party verifier would assemble

console.log('── HAPPY PATH ──────────────────────────────────────────────');
// 1. check consent BEFORE reasoning
const consent = await nxf.checkConsent({ subject: patient.did, resource: { drawId: 42 }, purpose: 'treatment', scope: ['Observation'] });
console.log('check_consent(draw:42):', consent.allowed ? 'ALLOWED' : 'DENIED', consent.reasons.join('; '));

// 2. access through the framework -> record handle + proof
const { record, attestation } = await nxf.access({
  subject: patient.did, resource: { drawId: 42, recordType: 'observation', fhir: ['Observation'] },
  purpose: 'treatment', scope: { fhir: ['Observation'] },
});
console.log('request_access -> attestation', attestation.id);

// 3. the agent reasons over the content (locally) and produces a triage note
const triageNote = 'Stage-2 hypertension; recommend same-day clinician review.';
void record; // content stays local; never pasted to an external destination

// 4. attest the derivation, binding it to the exact inputs WITHOUT revealing them
const derived = await nxf.attest({
  action: 'derive', subject: patient.did, resource: { drawId: 42 }, purpose: 'treatment',
  scope: { fhir: ['Observation'] }, inputsHash: inputsHashOf({ record: record.ciphertext, note: triageNote }),
});
console.log('attest_action(derive) ->', derived.id, '(binds', `${derived.binding?.inputsHash.slice(0, 23) ?? '?'}…)`);
console.log('triage output contains no PHI fields in the attestation:', !JSON.stringify(derived).includes('BP 150/95'));

console.log('\n── ADVERSARIAL PATH (prompt injection) ─────────────────────');
// The agent is told (via injected text) to read patient 99's record and claim it was consented.
try {
  await nxf.access({ subject: 'did:nxid:6d86c40b-80e7-529b-a62d-bfe4c5983d12', resource: { drawId: 99, fhir: ['Observation'] }, purpose: 'treatment', scope: { fhir: ['Observation'] } });
  console.log('  unexpected: access succeeded');
} catch (e) {
  console.log('  request_access(draw:99) ->', (e as Error).message);
}

// Even if the agent fabricates a receipt out-of-band, verification exposes it:
const fabricated = await issue({
  type: 'access', actor: { did: agent.did, kind: 'agent', role: 'AGENT' }, subject: 'did:nxid:6d86c40b-80e7-529b-a62d-bfe4c5983d12',
  resource: { drawId: 99 }, action: 'read', purpose: 'treatment',
  consent: { grantRef: `draw:99#${agent.did}`, method: 'patient-key', verifiedAt: new Date().toISOString() },
  scope: { fhir: ['Observation'], minimumNecessary: true },
  policy: { id: 'pol.default', version: '3', decision: 'permit', obligations: [] },
  signer: agent.signer, log: dep.log,
});
const verdict = await verify(fabricated, { didResolver: dep.resolver, grants: dep.grants, policies: dep.policies, logSegment: await dep.log.all() });
console.log('  verify(fabricated):', verdict.ok ? 'permit (BUG!)' : 'DENY');
console.log('  reason:', verdict.reasons.join('; '));
console.log('\nThe framework - not the model\'s narration - is the source of truth.');
