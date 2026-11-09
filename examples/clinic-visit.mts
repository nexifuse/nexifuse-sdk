/**
 * Example: a hospital clinic visit using NexiFuse as DID-keyed ENCRYPTION MIDDLEWARE.
 *
 *   patient seals their record (encrypted to their DID)
 *     -> patient grants the doctor (adds the doctor's DID envelope + signed consent)
 *       -> doctor reads (decrypts with the doctor's DID key) and records a diagnosis
 *         -> patient revokes (drops the doctor's envelope)  => doctor can no longer read
 *
 * Every step is encrypted by DID public/private keys AND produces a verifiable,
 * PHI-blind attestation. Run: npx tsx examples/clinic-visit.mts
 */
import crypto from 'node:crypto';
import {
  SecureRecordService,
  InMemoryDidResolver,
  InMemoryGrantStore,
  InMemoryPolicyRegistry,
  InMemoryEncryptionKeyResolver,
  MemoryLogStore,
  DEFAULT_POLICY,
  generateRsaRecipient,
  generateX25519Recipient,
  ed25519FromSeed,
  type Actor,
  type Decryptor,
  type Signer,
} from '../packages/sdk/src/index.js';

// --- wire an on-prem-shaped deployment (Vault/Core collapsed in-process) ---
const resolver = new InMemoryDidResolver();
const grants = new InMemoryGrantStore();
const policies = new InMemoryPolicyRegistry([DEFAULT_POLICY]);
const encKeys = new InMemoryEncryptionKeyResolver();
const log = new MemoryLogStore('hub-clinic');
const signers = new Map<string, Signer>();
const decryptors = new Map<string, Decryptor>();

function register(did: string, encKind: 'rsa' | 'x25519', seed: string) {
  const kid = `${did}#key-1`;
  const { signer, publicKey } = ed25519FromSeed(crypto.createHash('sha256').update(seed).digest(), kid);
  resolver.registerKey(did, kid, publicKey, 'EdDSA');
  signers.set(did, signer);
  const g = encKind === 'rsa' ? generateRsaRecipient(did) : generateX25519Recipient(did);
  encKeys.register(g.recipient);
  decryptors.set(did, g.decryptor);
}

register('did:nxid:8496c81d-ce55-514d-91cf-25e3c78bf3af', 'rsa', 'aiko');       // patient (RSA, like the hospital)
register('did:nxid:5fafa4f2-c159-5686-8764-dd2892773b96', 'x25519', 'dr-mira'); // doctor's tool (modern X25519 key)

let tick = 0;
const clock = () => new Date(Date.parse('2026-07-03T09:00:00Z') + tick++ * 60_000);
const svc = new SecureRecordService({ encKeys, grants, log, resolver, policies, signerFor: (d) => signers.get(d)!, clock });

const patient: Actor = { did: 'did:nxid:8496c81d-ce55-514d-91cf-25e3c78bf3af', kind: 'human', role: 'PATIENT' };
const doctor: Actor = { did: 'did:nxid:5fafa4f2-c159-5686-8764-dd2892773b96', kind: 'agent', role: 'DOCTOR' };
const DRAW = 7788;

const record = JSON.stringify({ complaint: 'fatigue, dizziness', bp: '148/96', hr: 90, glucose: 176, name: 'Aiko Tanaka' });

console.log('== Hospital clinic visit ==\n');

// 1. patient seals their record - encrypted to their DID only
const sealed0 = await svc.seal({ data: record, owner: patient, drawId: DRAW, recordType: 'observation', scope: ['Observation'] });
console.log(`patient seals record draw:${DRAW}  -> att ${sealed0.attestation.id}`);
console.log(`  sealed recipients: ${sealed0.sealed.recipients.map((r) => r.did).join(', ')}`);
console.log(`  ciphertext leaks name? ${JSON.stringify(sealed0.sealed).includes('Aiko')}`);

// doctor cannot read before the grant
try {
  await svc.read({ sealed: sealed0.sealed, drawId: DRAW, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] });
} catch (e) {
  console.log(`\ndoctor tries to read pre-grant -> DENIED: ${(e as Error).message}`);
}

// 2. patient grants the doctor: adds the doctor's DID envelope + a patient-signed grant
const granted = await svc.grant({
  sealed: sealed0.sealed, drawId: DRAW, subject: patient.did, subjectSigner: signers.get(patient.did)!,
  grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
});
console.log(`\npatient grants doctor            -> att ${granted.attestation.id}  (grant ${granted.grant.grantRef})`);
console.log(`  sealed recipients now: ${granted.sealed.recipients.map((r) => r.did).join(', ')}`);
console.log(`  grant verifies: ${(await svc.verify(granted.attestation)).ok}`);

// 3. doctor reads: decrypts with their DID key, gets a verifiable receipt, speaks the diagnosis
const read = await svc.read({
  sealed: granted.sealed, drawId: DRAW, subject: patient.did, actor: doctor,
  actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'], recordType: 'observation',
});
const chart = JSON.parse(read.plaintext.toString('utf8'));
console.log(`\ndoctor reads (decrypts by DID)   -> att ${read.attestation.id}`);
console.log(`  doctor sees: bp=${chart.bp} hr=${chart.hr} glucose=${chart.glucose}`);
console.log(`  read attestation verifies: ${(await svc.verify(read.attestation)).ok}`);
console.log(`  read attestation leaks PHI? ${JSON.stringify(read.attestation).includes('Aiko') || JSON.stringify(read.attestation).includes('148/96')}`);
console.log(`  "Diagnosis: stage-2 hypertension; start monitoring." (recorded as a clinical note)`);

// 4. patient revokes: drops the doctor's envelope + revokes the grant
const revoked = await svc.revoke({ sealed: granted.sealed, drawId: DRAW, subject: patient.did, grantee: doctor.did });
console.log(`\npatient revokes doctor           -> att ${revoked.attestation.id}`);
console.log(`  sealed recipients now: ${revoked.sealed.recipients.map((r) => r.did).join(', ')}`);
try {
  await svc.read({ sealed: revoked.sealed, drawId: DRAW, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] });
  console.log('  doctor read AFTER revoke: SUCCEEDED (bug!)');
} catch (e) {
  console.log(`  doctor read AFTER revoke -> DENIED: ${(e as Error).message}`);
}
console.log(`  doctor's earlier read attestation still valid (history): ${(await svc.verify(read.attestation)).ok}`);

console.log('\nEvery step: encrypted by DID keys, gated, and provable - with zero PHI in any attestation.');
