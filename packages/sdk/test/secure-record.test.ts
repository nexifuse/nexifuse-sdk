/**
 * SecureRecordService (encryption middleware): the seal -> grant -> read -> revoke
 * cycle. Encryption is keyed by DID public/private keys; each step mints a verifiable,
 * PHI-blind attestation; access fails closed after revocation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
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
  ConsentError,
  NexiFuseError,
  PolicyError,
  grantRefFor,
  open,
  recordContext,
  type Actor,
  type Decryptor,
  type Signer,
} from '../src/index.js';

const PHI = JSON.stringify({ bp: '150/95', hr: 88, glucose: 182, name: 'Jane Doe' });
const AT = '2026-06-01T12:00:03Z';

function setup() {
  const resolver = new InMemoryDidResolver();
  const grants = new InMemoryGrantStore();
  const policies = new InMemoryPolicyRegistry([DEFAULT_POLICY]);
  const encKeys = new InMemoryEncryptionKeyResolver();
  const log = new MemoryLogStore('hub-secure');
  const signers = new Map<string, Signer>();
  const decryptors = new Map<string, Decryptor>();

  function registerActor(did: string, encKind: 'rsa' | 'x25519', seed: string) {
    // signing identity (Ed25519) for attestations
    const kid = `${did}#key-1`;
    const { signer, publicKey } = ed25519FromSeed(crypto.createHash('sha256').update(seed).digest(), kid);
    resolver.registerKey(did, kid, publicKey, 'EdDSA');
    signers.set(did, signer);
    // encryption identity (RSA or X25519)
    const gen = encKind === 'rsa' ? generateRsaRecipient(did) : generateX25519Recipient(did);
    encKeys.register(gen.recipient);
    decryptors.set(did, gen.decryptor);
  }

  registerActor('did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff', 'rsa', 'jane');
  registerActor('did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668', 'x25519', 'doc');

  // Advancing clock: each operation is stamped a minute later, so a revoke lands
  // strictly after the read it follows (real time never ties two events).
  let tick = 0;
  const clock = () => new Date(Date.parse(AT) + tick++ * 60_000);
  const svc = new SecureRecordService({
    encKeys, grants, log, resolver, policies,
    signerFor: (did) => signers.get(did)!,
    clock,
  });
  return { svc, decryptors, signers, grants };
}

const patient: Actor = { did: 'did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff', kind: 'human', role: 'PATIENT' };
const doctor: Actor = { did: 'did:nxid:43740f48-2feb-5064-9c8f-2531bc96b668', kind: 'human', role: 'DOCTOR' };
const DRAW = 42;

test('seal -> grant -> read -> revoke: full DID-encryption lifecycle', async () => {
  const { svc, decryptors, signers } = setup();

  // 1. PATIENT seals their record (encrypted to their DID only).
  const sealResult = await svc.seal({
    data: PHI, owner: patient, drawId: DRAW, recordType: 'observation', scope: ['Observation'],
  });
  let sealed = sealResult.sealed;
  assert.equal(JSON.stringify(sealed).includes('Jane Doe'), false, 'no plaintext in sealed record');
  assert.equal(JSON.stringify(sealResult.attestation).includes('Jane Doe'), false, 'no PHI in attestation');
  assert.equal(sealResult.attestation.binding?.inputsHash, sealResult.sealed.contentCommit);
  assert.match(sealResult.sealed.contentCommit, /^kc:[0-9a-f]{64}$/);

  // Doctor cannot read yet: no grant, no envelope.
  await assert.rejects(
    () => svc.read({ sealed, drawId: DRAW, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] }),
    /no consent grant|holds no envelope/,
  );

  // 2. PATIENT grants the DOCTOR (adds a DID envelope + patient-signed grant + attest).
  const grantResult = await svc.grant({
    sealed, drawId: DRAW, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
  });
  sealed = grantResult.sealed;
  assert.ok(grantResult.grant.proof?.sig, 'grant is patient-signed');
  const gv = await svc.verify(grantResult.attestation);
  assert.equal(gv.ok, true, gv.reasons.join('; '));

  // 3. DOCTOR reads: decrypts with their DID key + gets a verifiable attestation.
  const readResult = await svc.read({
    sealed, drawId: DRAW, subject: patient.did, actor: doctor,
    actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'], recordType: 'observation',
  });
  assert.equal(readResult.plaintext.toString('utf8'), PHI, 'doctor decrypts the exact record');
  assert.equal(JSON.stringify(readResult.attestation).includes('Jane Doe'), false, 'no PHI in read attestation');
  assert.equal(readResult.attestation.binding?.inputsHash, sealResult.sealed.contentCommit, 'read binds the same record commitment');
  const rv = await svc.verify(readResult.attestation);
  assert.equal(rv.ok, true, rv.reasons.join('; '));

  // 4. PATIENT revokes the DOCTOR (drops the envelope + revokes the grant + attest).
  const revokeResult = await svc.revoke({ sealed, drawId: DRAW, subject: patient.did, grantee: doctor.did });
  sealed = revokeResult.sealed;

  // Doctor can no longer read - fails closed on BOTH gates.
  await assert.rejects(
    () => svc.read({ sealed, drawId: DRAW, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] }),
    /revoked|holds no envelope|not valid/,
  );

  // The earlier read attestation remains a valid historical fact (monotonic).
  const stillValid = await svc.verify(readResult.attestation);
  assert.equal(stillValid.ok, true, 'past read attestation stays valid after revocation');
});

test('a grant or revoke the policy refuses changes nothing', async () => {
  const { svc, decryptors, signers, grants } = setup();
  const s = await svc.seal({ data: PHI, owner: patient, drawId: 9, scope: ['Observation'] });
  const ref = grantRefFor(9, doctor.did);

  // The doctor grants themselves access to the patient's record: not the subject, and no
  // reviewer approval, so the high-risk rule refuses it.
  await assert.rejects(() => svc.grant({
    sealed: s.sealed, drawId: 9, subject: patient.did, grantorDecryptor: decryptors.get(patient.did)!,
    grantee: doctor.did, scope: ['Observation'], purpose: 'treatment', actor: doctor,
  }), PolicyError);
  assert.equal(await grants.get(ref), null, 'no consent grant was stored');
  assert.deepEqual(await grants.history(ref), []);

  // A real grant, then a revoke by someone other than the patient: refused, grant intact.
  const g = await svc.grant({
    sealed: s.sealed, drawId: 9, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
  });
  await assert.rejects(() => svc.revoke({ sealed: g.sealed, drawId: 9, subject: patient.did, grantee: doctor.did, actor: doctor }), PolicyError);
  const kept = await grants.get(ref);
  assert.ok(kept && !kept.revokedAt, 'the grant is still active');
  const read = await svc.read({
    sealed: g.sealed, drawId: 9, subject: patient.did, actor: doctor,
    actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'],
  });
  assert.equal(read.plaintext.toString('utf8'), PHI);
});

test('read fails closed when the grant is valid but the envelope was dropped', async () => {
  // Defense-in-depth: even if authorization state lagged, no envelope => no decrypt.
  const { svc, decryptors, signers } = setup();
  const s = await svc.seal({ data: PHI, owner: patient, drawId: 7, scope: ['Observation'] });
  const g = await svc.grant({
    sealed: s.sealed, drawId: 7, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
  });
  // Manually strip the doctor's envelope but leave the grant active.
  const strippedSealed = { ...g.sealed, recipients: g.sealed.recipients.filter((r) => r.did !== doctor.did) };
  await assert.rejects(
    () => svc.read({ sealed: strippedSealed, drawId: 7, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] }),
    /holds no envelope/,
  );
});

test('scope escalation at read time is refused', async () => {
  const { svc, decryptors, signers } = setup();
  const s = await svc.seal({ data: PHI, owner: patient, drawId: 8, scope: ['Observation'] });
  const g = await svc.grant({
    sealed: s.sealed, drawId: 8, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
  });
  await assert.rejects(
    () => svc.read({ sealed: g.sealed, drawId: 8, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation', 'Condition'] }),
    /exceeds grant/,
  );
});

// --- error and configuration branches ------------------------------------------
// The paths above are the happy lifecycle. These are the refusals: the service must
// fail closed before any envelope is opened, and the break-glass envelope must only
// help when a reviewer has actually signed off.

test('ttlSeconds shapes the receipt validity window', async () => {
  // Construct a service explicitly so ttlSeconds is exercised.
  const resolver = new InMemoryDidResolver();
  const grants = new InMemoryGrantStore();
  const policies = new InMemoryPolicyRegistry([DEFAULT_POLICY]);
  const encKeys = new InMemoryEncryptionKeyResolver();
  const log = new MemoryLogStore('hub-ttl');
  const kid = 'did:nxid:b6e4f4e5-d82e-5e8e-a9f2-b777b82a7e90#key-1';
  const { signer, publicKey } = ed25519FromSeed(crypto.createHash('sha256').update('t').digest(), kid);
  resolver.registerKey('did:nxid:b6e4f4e5-d82e-5e8e-a9f2-b777b82a7e90', kid, publicKey, 'EdDSA');
  const gen = generateRsaRecipient('did:nxid:b6e4f4e5-d82e-5e8e-a9f2-b777b82a7e90');
  encKeys.register(gen.recipient);
  const svc = new SecureRecordService({
    encKeys, grants, log, resolver, policies,
    signerFor: () => signer,
    clock: () => new Date(AT),
    ttlSeconds: 45,
  });
  const owner: Actor = { did: 'did:nxid:b6e4f4e5-d82e-5e8e-a9f2-b777b82a7e90', kind: 'human', role: 'PATIENT' };
  const { attestation } = await svc.seal({ data: PHI, owner, drawId: 7, scope: ['Observation'] });
  const span = (Date.parse(attestation.time.expiresAt) - Date.parse(attestation.time.issuedAt)) / 1000;
  assert.equal(span, 45);
});

test('reading a record you hold no envelope for is refused', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: patient.did, actor: doctor,
      actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'],
    }),
    /no consent grant|holds no envelope/,
  );
});

test('an unauthorized purpose is refused even with an envelope', async () => {
  const { svc, decryptors, signers } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  const g = await svc.grant({
    sealed, drawId: DRAW, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did,
    scope: ['Observation'], purpose: 'treatment',
  });
  await assert.rejects(
    () => svc.read({
      sealed: g.sealed, drawId: DRAW, subject: patient.did, actor: doctor,
      actorDecryptor: decryptors.get(doctor.did)!, purpose: 'research', scope: ['Observation'],
    }),
    ConsentError,
  );
});

test('scope beyond the grant is refused at read time', async () => {
  const { svc, decryptors, signers } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  const g = await svc.grant({
    sealed, drawId: DRAW, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did,
    scope: ['Observation'], purpose: 'treatment',
  });
  await assert.rejects(
    () => svc.read({
      sealed: g.sealed, drawId: DRAW, subject: patient.did, actor: doctor,
      actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment',
      scope: ['Observation', 'Condition'],
    }),
    /exceeds grant|scope/,
  );
});

test('the owner reads their own record without any grant (self-access)', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  // The default policy permits a PATIENT self-read under the HIPAA `patient-access`
  // purpose-of-use, not under `treatment` - the purpose code carries real meaning.
  const r = await svc.read({
    sealed, drawId: DRAW, subject: patient.did, actor: patient,
    actorDecryptor: decryptors.get(patient.did)!, purpose: 'patient-access', scope: ['Observation'],
  });
  assert.equal(r.plaintext.toString('utf8'), PHI, 'the data owner can always open their own record');
  assert.equal(r.attestation.actor.did, r.attestation.subject, 'self-access: actor is the subject');
});

test('a patient self-read under the wrong purpose is still policy-denied', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  // Being the data owner does not exempt the request from policy: `treatment` is not
  // a purpose the default policy grants to the PATIENT role.
  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: patient.did, actor: patient,
      actorDecryptor: decryptors.get(patient.did)!, purpose: 'treatment', scope: ['Observation'],
    }),
    PolicyError,
  );
});

test('every receipt the service mints verifies through its own verify()', async () => {
  const { svc, decryptors, signers } = setup();
  const s = await svc.seal({ data: PHI, owner: patient, drawId: DRAW, scope: ['Observation'] });
  assert.equal((await svc.verify(s.attestation)).ok, true);

  const g = await svc.grant({
    sealed: s.sealed, drawId: DRAW, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did,
    scope: ['Observation'], purpose: 'treatment',
  });
  assert.equal((await svc.verify(g.attestation)).ok, true);

  const rv = await svc.revoke({
    sealed: g.sealed, drawId: DRAW, subject: patient.did, grantee: doctor.did,
  });
  assert.equal((await svc.verify(rv.attestation)).ok, true);
});

test('sealing requires an encryption key for the owner', async () => {
  const resolver = new InMemoryDidResolver();
  const kid = 'did:nxid:3ff09324-d8be-55d8-be05-0d59bd864c24#key-1';
  const { signer, publicKey } = ed25519FromSeed(crypto.createHash('sha256').update('nokey').digest(), kid);
  resolver.registerKey('did:nxid:3ff09324-d8be-55d8-be05-0d59bd864c24', kid, publicKey, 'EdDSA');
  const svc = new SecureRecordService({
    encKeys: new InMemoryEncryptionKeyResolver(), // deliberately empty
    grants: new InMemoryGrantStore(),
    log: new MemoryLogStore('hub-nokey'),
    resolver,
    policies: new InMemoryPolicyRegistry([DEFAULT_POLICY]),
    signerFor: () => signer,
    clock: () => new Date(AT),
  });
  await assert.rejects(
    () => svc.seal({
      data: PHI,
      owner: { did: 'did:nxid:3ff09324-d8be-55d8-be05-0d59bd864c24', kind: 'human', role: 'PATIENT' },
      drawId: 9, scope: ['Observation'],
    }),
    NexiFuseError,
  );
});

test('reading a legacy v1 record binds the keyed commitment, never its plaintext sha256', async () => {
  const { svc, decryptors, signers } = setup();
  const { sealed: v2 } = await svc.seal({ data: PHI, owner: patient, drawId: 9, scope: ['Observation'] });
  const g = await svc.grant({
    sealed: v2, drawId: 9, subject: patient.did, subjectSigner: signers.get(patient.did)!,
    grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
  });
  const plainSha = 'sha256:' + crypto.createHash('sha256').update(PHI).digest('hex');
  // What a record written before sealed/v2 looks like: same ciphertext, a bare plaintext hash.
  const v1 = {
    schema: 'nexifuse.sealed/v1' as const, alg: v2.alg, ciphertext: v2.ciphertext,
    recipients: g.sealed.recipients, contentHash: plainSha,
  };
  const r = await svc.read({
    sealed: v1, drawId: 9, subject: patient.did, actor: doctor,
    actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'],
  });
  assert.equal(r.plaintext.toString('utf8'), PHI);
  assert.equal(r.attestation.binding?.inputsHash, v2.contentCommit, 'same commitment as the v2 form of the record');
  assert.equal(JSON.stringify(r.attestation).includes(plainSha.slice(7)), false, 'plaintext sha256 must not reach the receipt');
  const v = await svc.verify(r.attestation);
  assert.equal(v.ok, true, v.reasons.join('; '));
});

test('a record swapped into another draw fails closed instead of showing the wrong chart', async () => {
  const { svc, decryptors, signers } = setup();
  const grantDoctor = async (drawId: number, data: string) => {
    const { sealed } = await svc.seal({ data, owner: patient, drawId, scope: ['Observation'] });
    return (await svc.grant({
      sealed, drawId, subject: patient.did, subjectSigner: signers.get(patient.did)!,
      grantorDecryptor: decryptors.get(patient.did)!, grantee: doctor.did, scope: ['Observation'], purpose: 'treatment',
    })).sealed;
  };
  const labs = await grantDoctor(10, 'glucose 182');
  await grantDoctor(11, 'glucose 95');
  assert.ok(labs.ciphertext.startsWith('ctx1:'), 'service-sealed records are context-bound');
  // Storage now returns draw 10's record when draw 11 is asked for. The doctor holds a
  // grant and an envelope for both, so only the ciphertext binding can catch it.
  await assert.rejects(
    () => svc.read({ sealed: labs, drawId: 11, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] }),
    /wrong record context/,
  );
  const ok = await svc.read({ sealed: labs, drawId: 10, subject: patient.did, actor: doctor, actorDecryptor: decryptors.get(doctor.did)!, purpose: 'treatment', scope: ['Observation'] });
  assert.equal(ok.plaintext.toString(), 'glucose 182');
  // Outside the service, recordContext() gives the same binding.
  const direct = await open(labs, decryptors.get(doctor.did)!, { context: recordContext(10, patient.did) });
  assert.equal(direct.toString(), 'glucose 182');
});
