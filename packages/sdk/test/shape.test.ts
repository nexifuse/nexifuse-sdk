/**
 * validateShape() is the FIRST gate in verify(): if it reports an issue, verify()
 * returns immediately and every later check (signature, consent, scope, policy) is
 * skipped. So each rejection branch here is a fail-closed path in its own right —
 * a branch that silently stopped rejecting would let malformed input reach code
 * that assumes the field is well-typed.
 *
 * The suite mints a REAL attestation, then mutates exactly one field per case and
 * asserts the specific issue path is raised. Starting from a genuine receipt (not
 * a hand-written literal) means the "valid" baseline cannot drift away from what
 * issue() actually produces.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createLocalDeployment, validateShape, type Attestation } from '../src/index.js';

const AT = '2026-06-01T12:00:03Z';

async function validAttestation(): Promise<Attestation> {
  const dep = createLocalDeployment();
  const patient = dep.registerIdentity({ did: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d', role: 'PATIENT', kind: 'human', seed: 'p' });
  const agent = dep.registerIdentity({ did: 'did:nxid:aa045b9f-d433-5a08-9ec4-fc0fb0d60816', role: 'AGENT', kind: 'agent', seed: 'a' });
  dep.putRecord({ drawId: 77, recordType: 'laboratory', ciphertext: 'ENC(77)' });
  await dep.issueGrant({ patient, grantee: agent.did, drawId: 77, scope: ['Observation'], purpose: ['treatment'] });
  const nxf = dep.clientFor(agent, { clock: () => new Date(AT) });
  const { attestation } = await nxf.access({
    subject: patient.did,
    resource: { drawId: 77, fhir: ['Observation'] },
    purpose: 'treatment',
    scope: { fhir: ['Observation'] },
  });
  return attestation;
}

const base = await validAttestation();
const clone = (): any => JSON.parse(JSON.stringify(base));
const paths = (o: unknown) => validateShape(o).map((i) => i.path);

test('a genuine attestation has no shape issues', () => {
  assert.deepEqual(validateShape(base), []);
});

test('non-objects are rejected as $', () => {
  for (const v of [null, undefined, 42, 'str', true]) {
    assert.deepEqual(paths(v), ['$'], `${String(v)} must be rejected at $`);
  }
});

/** [case name, mutation, the issue path it must raise] */
const CASES: [string, (a: any) => void, string][] = [
  // --- envelope ---
  ['wrong schema id',            (a) => { a.schema = 'nope'; },                    'schema'],
  ['missing schema',             (a) => { delete a.schema; },                      'schema'],
  ['id not att_-prefixed',       (a) => { a.id = 'xyz'; },                         'id'],
  ['id not a string',            (a) => { a.id = 1; },                             'id'],
  ['unknown type',               (a) => { a.type = 'other'; },                     'type'],

  // --- actor ---
  ['actor not an object',        (a) => { a.actor = 'x'; },                        'actor'],
  ['actor null',                 (a) => { a.actor = null; },                       'actor'],
  ['actor.did not a DID',        (a) => { a.actor.did = 'agent/a'; },              'actor.did'],
  ['actor.did not a string',     (a) => { a.actor.did = 7; },                      'actor.did'],
  ['unknown actor.kind',         (a) => { a.actor.kind = 'robot'; },               'actor.kind'],
  ['unknown actor.role',         (a) => { a.actor.role = 'WIZARD'; },              'actor.role'],
  ['onBehalfOf wrong type',      (a) => { a.actor.onBehalfOf = 3; },               'actor.onBehalfOf'],

  // --- subject / resource ---
  ['subject not a DID',          (a) => { a.subject = 'patient/p'; },              'subject'],
  ['resource not an object',     (a) => { a.resource = 5; },                       'resource'],
  ['resource null',              (a) => { a.resource = null; },                    'resource'],
  ['drawId not a number',        (a) => { a.resource.drawId = '77'; },             'resource.drawId'],
  ['drawId not an integer',      (a) => { a.resource.drawId = 7.5; },              'resource.drawId'],
  ['recordType wrong type',      (a) => { a.resource.recordType = 9; },            'resource.recordType'],
  ['resource.fhir not an array', (a) => { a.resource.fhir = 'Observation'; },      'resource.fhir'],

  // --- verbs ---
  ['unknown action',             (a) => { a.action = 'delete'; },                  'action'],
  ['unknown purpose',            (a) => { a.purpose = 'marketing'; },              'purpose'],

  // --- consent ---
  ['consent not an object',      (a) => { a.consent = 0; },                        'consent'],
  ['consent null',               (a) => { a.consent = null; },                     'consent'],
  ['grantRef not a string',      (a) => { a.consent.grantRef = 1; },               'consent.grantRef'],
  ['unknown consent method',     (a) => { a.consent.method = 'vibes'; },           'consent.method'],
  ['verifiedAt not RFC3339',     (a) => { a.consent.verifiedAt = 'yesterday'; },   'consent.verifiedAt'],

  // --- scope (minimum necessary) ---
  ['scope not an object',        (a) => { a.scope = []; a.scope.fhir = undefined; }, 'scope.fhir'],
  ['scope null',                 (a) => { a.scope = null; },                       'scope'],
  ['scope.fhir empty',           (a) => { a.scope.fhir = []; },                    'scope.fhir'],
  ['scope.fhir not an array',    (a) => { a.scope.fhir = 'Observation'; },         'scope.fhir'],
  ['minimumNecessary not bool',  (a) => { a.scope.minimumNecessary = 'true'; },    'scope.minimumNecessary'],

  // --- policy ---
  ['policy not an object',       (a) => { a.policy = 'p'; },                       'policy'],
  ['policy null',                (a) => { a.policy = null; },                      'policy'],
  ['policy.id not a string',     (a) => { a.policy.id = 1; },                      'policy.id'],
  ['policy.version not string',  (a) => { a.policy.version = 3; },                 'policy.version'],
  ['policy.decision invalid',    (a) => { a.policy.decision = 'maybe'; },          'policy.decision'],
  ['obligations not an array',   (a) => { a.policy.obligations = {}; },            'policy.obligations'],
  ['obligation not an object',   (a) => { a.policy.obligations = [42]; },          'policy.obligations[0]'],
  ['obligation without boolean', (a) => { a.policy.obligations = [{ id: 'o', fulfilled: 'yes' }]; }, 'policy.obligations[0]'],
  ['obligation array hole',      (a) => { const o: unknown[] = []; o[1] = { id: 'o', fulfilled: true }; a.policy.obligations = o; }, 'policy.obligations[0]'],

  // --- binding ---
  ['binding not an object',      (a) => { a.binding = 'x'; },                      'binding.inputsHash'],
  ['binding null',               (a) => { a.binding = null; },                     'binding.inputsHash'],
  ['inputsHash malformed',       (a) => { a.binding = { inputsHash: 'sha256:zz' }; }, 'binding.inputsHash'],
  ['derive without binding',     (a) => { a.action = 'derive'; delete a.binding; }, 'binding'],

  // --- time ---
  ['time not an object',         (a) => { a.time = 'now'; },                       'time'],
  ['time null',                  (a) => { a.time = null; },                        'time'],
  ['issuedAt not RFC3339',       (a) => { a.time.issuedAt = 'soon'; },             'time.issuedAt'],
  ['notBefore not RFC3339',      (a) => { a.time.notBefore = 'soon'; },            'time.notBefore'],
  ['expiresAt not RFC3339',      (a) => { a.time.expiresAt = 'soon'; },            'time.expiresAt'],

  // --- proof / log ---
  ['proof not an object',        (a) => { a.proof = 1; },                          'proof'],
  ['proof null',                 (a) => { a.proof = null; },                       'proof'],
  ['actorSig not a string',      (a) => { a.proof.actorSig = 1; },                 'proof.actorSig'],
  ['actorSig empty',             (a) => { a.proof.actorSig = ''; },                'proof.actorSig'],
  ['proof.log not an object',    (a) => { a.proof.log = 'l'; },                    'proof.log'],
  ['proof.log null',             (a) => { a.proof.log = null; },                   'proof.log'],
  ['logId not a string',         (a) => { a.proof.log.logId = 1; },                'proof.log.logId'],
  ['seq not a number',           (a) => { a.proof.log.seq = '1'; },                'proof.log.seq'],
  ['prevHash malformed',         (a) => { a.proof.log.prevHash = 'sha256:XYZ'; },  'proof.log.prevHash'],
  ['entryHash malformed',        (a) => { a.proof.log.entryHash = 'nope'; },       'proof.log.entryHash'],
  ['unsigned extra in proof',    (a) => { a.proof.note = 'trust me'; },            'proof.note'],
  ['unsigned extra in proof.log',(a) => { a.proof.log.note = 'trust me'; },        'proof.log.note'],
  ['zk not a string',            (a) => { a.proof.zk = 1; },                       'proof.zk'],

  // --- anchor (optional, but validated when present) ---
  ['anchor.network not string',  (a) => { a.proof.anchor = { network: 1, root: 'sha256:' + 'a'.repeat(64), inclusion: 'i' }; }, 'proof.anchor.network'],
  ['anchor.root malformed',      (a) => { a.proof.anchor = { network: 'midnight', root: 'bad', inclusion: 'i' }; },            'proof.anchor.root'],
  ['anchor.inclusion not string',(a) => { a.proof.anchor = { network: 'midnight', root: 'sha256:' + 'a'.repeat(64), inclusion: 2 }; }, 'proof.anchor.inclusion'],
  ['anchor null',                (a) => { a.proof.anchor = null; },                'proof.anchor'],
  ['unsigned extra in anchor',   (a) => { a.proof.anchor = { network: 'midnight', root: 'sha256:' + 'a'.repeat(64), inclusion: 'i', txHint: 'x' }; }, 'proof.anchor.txHint'],
];

for (const [name, mutate, expected] of CASES) {
  test(`shape rejects: ${name}`, () => {
    const a = clone();
    mutate(a);
    const got = paths(a);
    assert.ok(got.includes(expected), `expected issue at "${expected}", got [${got.join(', ')}]`);
  });
}

// --- approvals: the PHI-hygiene surface, validated element by element ---
const APPROVAL = {
  obligationId: 'obl.human-approval',
  reviewer: 'did:nxid:5cd5536d-1737-5d89-b4c4-c119f049240d',
  subject: 'did:nxid:8cc78247-0d63-5a63-a02e-bf171c9b645d',
  action: 'write',
  drawId: 1,
  evidenceRef: 'ticket-1',
  approvedAt: AT,
  expiresAt: AT,
  nonce: 'n1',
  sig: 'jws',
};

test('a well-formed approvals array is accepted', () => {
  const a = clone();
  a.approvals = [{ ...APPROVAL }];
  assert.deepEqual(validateShape(a), []);
});

test('approvals must be an array', () => {
  const a = clone();
  a.approvals = { ...APPROVAL };
  assert.ok(paths(a).includes('approvals'));
});

test('a non-object approval element is rejected and short-circuits that element', () => {
  const a = clone();
  a.approvals = ['nope'];
  assert.deepEqual(paths(a), ['approvals[0]']);
});

for (const f of ['obligationId', 'reviewer', 'subject', 'evidenceRef', 'nonce', 'sig']) {
  test(`approvals[0].${f} must be a non-empty string`, () => {
    for (const bad of ['', 7, undefined]) {
      const a = clone();
      a.approvals = [{ ...APPROVAL, [f]: bad }];
      assert.ok(paths(a).includes(`approvals[0].${f}`), `${f}=${String(bad)} must be rejected`);
    }
  });
}

test('approvals[0].approvedAt must be RFC3339', () => {
  const a = clone();
  a.approvals = [{ ...APPROVAL, approvedAt: 'last tuesday' }];
  assert.ok(paths(a).includes('approvals[0].approvedAt'));
});

test('approvals[0].expiresAt must be RFC3339', () => {
  const a = clone();
  a.approvals = [{ ...APPROVAL, expiresAt: 'tomorrow' }];
  assert.ok(paths(a).includes('approvals[0].expiresAt'));
});

test('approvals[0].action must be an action verb', () => {
  for (const bad of ['delete', undefined, 3]) {
    const a = clone();
    a.approvals = [{ ...APPROVAL, action: bad as any }];
    assert.ok(paths(a).includes('approvals[0].action'), `action=${String(bad)} must be rejected`);
  }
});

test('approvals[0].drawId must be an integer', () => {
  for (const bad of ['1', 1.5, undefined, Number.MAX_SAFE_INTEGER + 1]) {
    const a = clone();
    a.approvals = [{ ...APPROVAL, drawId: bad as any }];
    assert.ok(paths(a).includes('approvals[0].drawId'), `drawId=${String(bad)} must be rejected`);
  }
});

test('approvals[0].reviewer must be a DID', () => {
  const a = clone();
  a.approvals = [{ ...APPROVAL, reviewer: 'reviewer/r' }];
  assert.ok(paths(a).includes('approvals[0].reviewer'));
});

test('PHI hygiene: an approval carrying any extra field is rejected', () => {
  const a = clone();
  a.approvals = [{ ...APPROVAL, patientName: 'Ana Silva' }];
  assert.ok(
    paths(a).includes('approvals[0].patientName'),
    'a free-form field on an approval is a PHI egress vector and must be rejected',
  );
});

test('each bad element is reported against its own index', () => {
  const a = clone();
  a.approvals = [{ ...APPROVAL }, { ...APPROVAL, nonce: '' }];
  const got = paths(a);
  assert.ok(got.includes('approvals[1].nonce'), `got [${got.join(', ')}]`);
  assert.ok(!got.some((p) => p.startsWith('approvals[0]')), 'the valid element must not be flagged');
});

test('every issue carries a path and a message', () => {
  const a = clone();
  a.schema = 'x';
  a.actor = null;
  for (const i of validateShape(a)) {
    assert.equal(typeof i.path, 'string');
    assert.ok(i.message.length > 0, `issue at ${i.path} has no message`);
  }
});
