/**
 * Self-access: the data subject reading their own record.
 *
 * This closed an inconsistency inside the engine. `verify()` treats a patient actor
 * whose DID equals the subject as satisfied consent, and DEFAULT_POLICY has always
 * carried `r.patient-access` ("patients may always read their own data"), but `read()`
 * still demanded a consent grant. So a patient could not read their own chart, and the
 * engine would refuse to mint a receipt that its own verifier would have accepted.
 *
 * What must NOT change: self-access is an exemption from gate 1 (consent) only. Gate 2,
 * holding a DID envelope, still applies, so it grants nothing to someone who merely
 * claims to be the subject.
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
  ed25519FromSeed,
  type Actor,
  type Decryptor,
  type Signer,
} from '../src/index.js';

const PHI = JSON.stringify({ bp: '118/76', note: 'OWN CHART' });
const AT = '2026-07-19T10:00:00Z';
const DRAW = 5150;

function setup() {
  const resolver = new InMemoryDidResolver();
  const encKeys = new InMemoryEncryptionKeyResolver();
  const signers = new Map<string, Signer>();
  const decryptors = new Map<string, Decryptor>();
  const reg = (did: string) => {
    const kid = `${did}#key-1`;
    const { signer, publicKey } = ed25519FromSeed(crypto.createHash('sha256').update(did).digest(), kid);
    resolver.registerKey(did, kid, publicKey, 'EdDSA');
    signers.set(did, signer);
    const g = generateRsaRecipient(did);
    encKeys.register(g.recipient);
    decryptors.set(did, g.decryptor);
  };
  reg('did:nxid:a7374e83-128a-580f-8ae3-66588ddc078b');
  reg('did:nxid:6d86c40b-80e7-529b-a62d-bfe4c5983d12');

  let tick = 0;
  const svc = new SecureRecordService({
    encKeys, grants: new InMemoryGrantStore(), log: new MemoryLogStore('hub-self'),
    resolver, policies: new InMemoryPolicyRegistry([DEFAULT_POLICY]),
    signerFor: (d) => signers.get(d)!,
    clock: () => new Date(Date.parse(AT) + tick++ * 60_000),
  });
  return { svc, decryptors };
}

const ana: Actor = { did: 'did:nxid:a7374e83-128a-580f-8ae3-66588ddc078b', kind: 'human', role: 'PATIENT' };
const other: Actor = { did: 'did:nxid:6d86c40b-80e7-529b-a62d-bfe4c5983d12', kind: 'human', role: 'PATIENT' };

test('a patient can read their own record without granting themselves consent', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: ana, drawId: DRAW, scope: ['Observation'] });

  const { plaintext, attestation } = await svc.read({
    sealed, drawId: DRAW, subject: ana.did, actor: ana,
    actorDecryptor: decryptors.get(ana.did)!, purpose: 'patient-access', scope: ['Observation'],
  });

  assert.equal(plaintext.toString('utf8'), PHI, 'the subject recovers their own record');
  assert.equal(attestation.consent.method, 'patient-key', "authorized by the patient's own key");
  assert.equal(JSON.stringify(attestation).includes('OWN CHART'), false, 'no PHI in the receipt');
});

test('the self-access receipt verifies', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: ana, drawId: DRAW, scope: ['Observation'] });
  const { attestation } = await svc.read({
    sealed, drawId: DRAW, subject: ana.did, actor: ana,
    actorDecryptor: decryptors.get(ana.did)!, purpose: 'patient-access', scope: ['Observation'],
  });

  const v = await svc.verify(attestation);
  assert.equal(v.ok, true, v.reasons.join('; '));
  const consent = v.checks.find((c) => c.name === 'consent');
  assert.match(consent?.reason ?? '', /self-access/);
});

test('claiming to be the subject grants nothing without the envelope', async () => {
  // The exemption is from consent only. Someone else naming themselves as the subject
  // still cannot open a record they hold no envelope for.
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: ana, drawId: DRAW, scope: ['Observation'] });

  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: other.did, actor: other,
      actorDecryptor: decryptors.get(other.did)!, purpose: 'patient-access', scope: ['Observation'],
    }),
    /holds no envelope/,
  );
});

test('matching DIDs is not self-access unless the actor is the patient', async () => {
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: ana, drawId: DRAW, scope: ['Observation'] });
  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: ana.did,
      actor: { did: ana.did, kind: 'agent', role: 'AGENT' },
      actorDecryptor: decryptors.get(ana.did)!, purpose: 'patient-access', scope: ['Observation'],
    }),
    /no consent grant/,
  );
});

test('self-access does not weaken the gate for anyone else', async () => {
  // A third party reading the same record still needs a real grant.
  const { svc, decryptors } = setup();
  const { sealed } = await svc.seal({ data: PHI, owner: ana, drawId: DRAW, scope: ['Observation'] });

  await assert.rejects(
    () => svc.read({
      sealed, drawId: DRAW, subject: ana.did, actor: other,
      actorDecryptor: decryptors.get(other.did)!, purpose: 'treatment', scope: ['Observation'],
    }),
    /no consent grant/,
  );
});
